package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/renothingg/redns/internal/config"
	"github.com/renothingg/redns/internal/lists"
	"github.com/renothingg/redns/internal/state"
)

func writeSettingsConfig(t *testing.T, path, upstream string, enabled bool) *config.Config {
	t.Helper()
	body := fmt.Sprintf(`hostname: dns.example.org
public_ipv4: 192.0.2.1
access: {mode: public}
tls: {acme: false, self_signed: true}
state_file: state.json
upstream:
  servers: [%q]
  fallback: []
block:
  enabled: %t
  lists:
    - domains: [ads.example]
`, upstream, enabled)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFailedReloadKeepsConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	a, err := New(context.Background(), writeSettingsConfig(t, path, "1.1.1.1", true), "test")
	if err != nil {
		t.Fatal(err)
	}
	if decide(a.res.Policy(), "ads.example") != "block" {
		t.Fatal("precondition")
	}
	writeSettingsConfig(t, path, "unknown://bad.example", false)
	if err := a.Reload(context.Background()); err == nil {
		t.Fatal("expected invalid upstream to be rejected")
	}
	if v := a.Upstreams(); v.Servers[0] != "1.1.1.1" || decide(a.res.Policy(), "ads.example") != "block" {
		t.Fatalf("reload failed, but ads.example=%s, server in admin=%v", decide(a.res.Policy(), "ads.example"), v.Servers)
	}
}

func TestResetKeepsWorkingOverrideOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	a, err := New(context.Background(), writeSettingsConfig(t, path, "1.1.1.1", true), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetUpstreams([]string{"9.9.9.9"}, nil); err != nil {
		t.Fatal(err)
	}
	cfg := writeSettingsConfig(t, path, "unknown://bad.example", true)
	if err := a.Reload(context.Background()); err == nil {
		t.Fatal("invalid reset target accepted during reload")
	}
	if v := a.Upstreams(); v.Source != "admin" || v.ConfigServers[0] != "1.1.1.1" {
		t.Fatalf("reload changed active or base upstreams: %+v", v)
	}
	if err := a.ResetUpstreams(); err == nil || a.store.Get().Upstream == nil {
		t.Fatal("invalid configuration on disk should prevent removal of the working override")
	}
	// A persisted override can also mask an invalid base on startup.
	a, err = New(context.Background(), cfg, "startup")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ResetUpstreams(); err == nil {
		t.Fatal("expected reset to fail with invalid base config")
	}
	if _, err := New(context.Background(), cfg, "restart"); err != nil {
		t.Errorf("restart failed after unsuccessful reset: %v", err)
	}
	if a.store.Get().Upstream == nil {
		t.Fatal("working override was removed on disk")
	}
	writeSettingsConfig(t, path, "8.8.8.8", true)
	if err := a.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.ResetUpstreams(); err != nil {
		t.Fatal(err)
	}
	if v := a.Upstreams(); v.Source != "config" || v.Servers[0] != "8.8.8.8" {
		t.Fatalf("reset after repair: %+v", v)
	}
}

func TestIncompleteBlockState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := writeSettingsConfig(t, path, "1.1.1.1", true)
	if err := os.WriteFile(cfg.Resolve(cfg.State), []byte(`{"block":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := New(context.Background(), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	if v := a.Block(); v.Source != "config" || !v.Enabled || v.OverrideInvalid == "" {
		t.Fatalf("expected fallback and warning, got %+v, ads.example=%s", v, decide(a.res.Policy(), "ads.example"))
	}
}

func TestUpstreamStateBound(t *testing.T) {
	a := testApp(t, []string{"1.1.1.1"}, time.Second)
	var ss []string
	for i := range 33 {
		ss = append(ss, fmt.Sprintf("ns%d.example", i))
	}
	if _, err := a.store.Update(func(d *state.Data) error { d.Upstream = &state.UpstreamOverride{Servers: ss}; return nil }); err != nil {
		t.Fatal(err)
	}
	if v := a.Upstreams(); v.Source != "config" || v.OverrideInvalid == "" {
		t.Fatalf("accepted %d upstreams from state", len(v.Servers))
	}
}

func TestDisabledBlockNoFile(t *testing.T) {
	cfg := config.Default()
	cfg.Dir = t.TempDir()
	cfg.Block.Enabled = false
	cfg.Block.Lists = []config.ListSource{{File: "missing.txt"}}
	if _, _, err := BuildPolicy(context.Background(), cfg, lists.NewFetcher("")); err != nil {
		t.Fatalf("disabled block file stopped policy construction: %v", err)
	}
	a := testBlockApp(t, cfg)
	if err := a.SetBlock(true, nil, nil); err == nil || a.store.Get().Block != nil || a.Block().Enabled {
		t.Fatal("enabling with missing files must fail before persistence")
	}
}

func TestInlineAllowException(t *testing.T) {
	cfg := config.Default()
	cfg.Block.Enabled = true
	cfg.Block.Lists = []config.ListSource{{Domains: []string{"ads.example"}}}
	cfg.Block.Allow = []config.ListSource{{Domains: []string{"@@||ads.example^"}}}
	p, _, err := BuildPolicy(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	if act, _ := p.Decide("ads.example"); act.String() != "forward" {
		t.Errorf("inline exception lost: %v", act)
	}
	a := testBlockApp(t, cfg)
	if err := a.SetBlock(true, a.Block().Allow, []string{"manual.example"}); err != nil {
		t.Fatal(err)
	}
	if decide(a.res.Policy(), "ads.example") != "forward" {
		t.Fatal("saving manual domains dropped an inline exception")
	}
}

func TestPlayStationList(t *testing.T) {
	cfg := config.Default()
	cfg.Proxy.Lists = []config.ListSource{{File: "../../lists/games.txt"}}
	p, _, err := BuildPolicy(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"gs2.ww.prod.dl.playstation.net":  "proxy",
		"gst.prod.dl.playstation.net":     "proxy",
		"sgst.prod.dl.playstation.net":    "proxy",
		"d001.ps5.update.playstation.net": "proxy",
		"f001.ps5.update.playstation.net": "proxy",
		"rnps.dl.playstation.net":         "forward",
		"ps5.np.playstation.net":          "forward",
	} {
		if got := decide(p, host); got != want {
			t.Errorf("%s: got %s, expected %s", host, got, want)
		}
	}
}
