package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/renothingg/redns/internal/dnsx"
	"github.com/renothingg/redns/internal/state"
	"github.com/renothingg/redns/internal/stats"
)

func testApp(t *testing.T, base []string, timeout time.Duration) *App {
	t.Helper()
	st, err := state.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	up, err := dnsx.NewUpstream(base, nil, timeout)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{
		store: st,
		res:   dnsx.NewResolver(dnsx.Options{}, nil, nil, up, nil, stats.New(0), nil),
	}
	a.upBase.Store(&upstreamBase{servers: base, timeout: timeout})
	return a
}

func TestUpstreamOverrideAppliesAndResets(t *testing.T) {
	const timeout = 2500 * time.Millisecond
	a := testApp(t, []string{"8.8.8.8", "8.8.4.4"}, timeout)

	if err := a.SetUpstreams([]string{" 1.1.1.1 ", "", "1.1.1.1", "9.9.9.9"}, []string{"149.112.112.112"}); err != nil {
		t.Fatal(err)
	}
	ov := a.store.Get().Upstream
	if ov == nil || !slices.Equal(ov.Servers, []string{"1.1.1.1", "9.9.9.9"}) || !slices.Equal(ov.Fallback, []string{"149.112.112.112"}) {
		t.Fatalf("stored override = %+v", ov)
	}
	v := a.Upstreams()
	if v.Source != "admin" || !slices.Equal(v.Servers, []string{"1.1.1.1", "9.9.9.9"}) ||
		!slices.Equal(v.Fallback, []string{"149.112.112.112"}) ||
		!slices.Equal(v.ConfigServers, []string{"8.8.8.8", "8.8.4.4"}) ||
		v.TimeoutMs != timeout.Milliseconds() {
		t.Fatalf("view = %+v", v)
	}

	if err := a.ResetUpstreams(); err != nil {
		t.Fatal(err)
	}
	if a.store.Get().Upstream != nil {
		t.Fatal("override not cleared")
	}
	v = a.Upstreams()
	if v.Source != "config" || !slices.Equal(v.Servers, []string{"8.8.8.8", "8.8.4.4"}) || len(v.Fallback) != 0 {
		t.Fatalf("view after reset = %+v", v)
	}
}

func TestSetUpstreamsRejectsBadInput(t *testing.T) {
	a := testApp(t, []string{"8.8.8.8"}, time.Second)
	if err := a.SetUpstreams(nil, nil); err == nil {
		t.Fatal("empty primary accepted")
	}
	if err := a.SetUpstreams([]string{"8.8.8"}, nil); err == nil {
		t.Fatal("bad server accepted")
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.0.%d", i+1)
	}
	if err := a.SetUpstreams(many, nil); err == nil {
		t.Fatal("too many servers accepted")
	}
	if a.store.Get().Upstream != nil {
		t.Fatal("state changed after failed saves")
	}
}

func TestInvalidOverrideIgnored(t *testing.T) {
	a := testApp(t, []string{"8.8.8.8"}, time.Second)
	if _, err := a.store.Update(func(d *state.Data) error {
		d.Upstream = &state.UpstreamOverride{Servers: []string{"8.8.8"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	v := a.Upstreams()
	if v.Source != "config" || v.OverrideInvalid == "" || !slices.Equal(v.Servers, []string{"8.8.8.8"}) {
		t.Fatalf("view = %+v", v)
	}
}

func TestMalformedOverrideIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"tokens":[],"revoked":[],"bans":[],"upstream":{"servers":"8.8.8.8"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	up, err := dnsx.NewUpstream([]string{"8.8.8.8"}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{
		store: st,
		res:   dnsx.NewResolver(dnsx.Options{}, nil, nil, up, nil, stats.New(0), nil),
	}
	a.upBase.Store(&upstreamBase{servers: []string{"8.8.8.8"}, timeout: time.Second})
	v := a.Upstreams()
	if v.Source != "config" || v.OverrideInvalid == "" || !slices.Equal(v.Servers, []string{"8.8.8.8"}) {
		t.Fatalf("view = %+v", v)
	}
}

func TestSetBaseUpstreamKeepsOverrideAndUpdatesTimeout(t *testing.T) {
	a := testApp(t, []string{"8.8.8.8"}, 2500*time.Millisecond)
	if err := a.SetUpstreams([]string{"1.1.1.1"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.setBaseUpstream([]string{"77.88.8.8"}, nil, time.Second); err != nil {
		t.Fatal(err)
	}
	v := a.Upstreams()
	if v.TimeoutMs != 1000 || v.Source != "admin" || !slices.Equal(v.Servers, []string{"1.1.1.1"}) ||
		!slices.Equal(v.ConfigServers, []string{"77.88.8.8"}) {
		t.Fatalf("view = %+v", v)
	}

	b := testApp(t, []string{"8.8.8.8"}, 2500*time.Millisecond)
	if err := b.setBaseUpstream([]string{"77.88.8.8"}, nil, time.Second); err != nil {
		t.Fatal(err)
	}
	v = b.Upstreams()
	if v.Source != "config" || !slices.Equal(v.Servers, []string{"77.88.8.8"}) || v.TimeoutMs != 1000 {
		t.Fatalf("view without override = %+v", v)
	}
}
