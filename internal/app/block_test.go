package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/renothingg/redns/internal/config"
	"github.com/renothingg/redns/internal/dnsx"
	"github.com/renothingg/redns/internal/lists"
	"github.com/renothingg/redns/internal/state"
	"github.com/renothingg/redns/internal/stats"
)

func testBlockApp(t *testing.T, cfg *config.Config) *App {
	t.Helper()
	st, err := state.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	up, err := dnsx.NewUpstream([]string{"8.8.8.8"}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, store: st, stats: stats.New(0)}
	a.base, err = loadBase(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	a.polCfg = cfg
	a.blockCfg = cfg.Block
	a.res = dnsx.NewResolver(dnsx.Options{}, nil, nil, up, nil, stats.New(0), nil)
	if err := a.applyBlockLocked(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestBlockOverrideAppliesInstantly(t *testing.T) {
	a := testBlockApp(t, testBlockConfig())
	dec := func(name string) string { act, _ := a.res.Policy().Decide(name); return act.String() }

	if dec("ads.example") != "block" || dec("oneme.ru") != "forward" || dec("sub.oneme.ru") != "forward" {
		t.Fatalf("initial policy wrong")
	}
	// empty allow override must REPLACE config inline allow (oneme becomes blocked)
	if err := a.SetBlock(true, []string{}, []string{"manual.example"}); err != nil {
		t.Fatal(err)
	}
	if dec("oneme.ru") != "block" || dec("api.oneme.ru") != "block" {
		t.Fatalf("config inline allow was not replaced by empty override")
	}
	if dec("manual.example") != "block" || dec("sub.manual.example") != "block" {
		t.Fatalf("manual block not applied")
	}
	if v := a.Block(); v.Source != "admin" || v.Enabled != true || len(v.Allow) != 0 ||
		!slices.Equal(v.Domains, []string{"manual.example"}) || !v.ConfigEnabled || !slices.Equal(v.ConfigAllow, []string{"oneme.ru"}) {
		t.Fatalf("view = %+v", v)
	}
	if ov := a.store.Get().Block; ov == nil || !ov.Enabled || len(ov.Allow) != 0 || ov.Domains[0] != "manual.example" {
		t.Fatalf("stored override = %+v", ov)
	}

	// parent allow covers subdomains; manual block cleared
	if err := a.SetBlock(true, []string{"oneme.ru"}, nil); err != nil {
		t.Fatal(err)
	}
	if dec("oneme.ru") != "forward" || dec("api.oneme.ru") != "forward" {
		t.Fatalf("parent allow must cover subdomains")
	}
	if dec("manual.example") != "forward" {
		t.Fatalf("manual block should be cleared")
	}

	// subdomain allow does not cover parent
	if err := a.SetBlock(true, []string{"api.oneme.ru"}, nil); err != nil {
		t.Fatal(err)
	}
	if dec("api.oneme.ru") != "forward" || dec("oneme.ru") != "block" {
		t.Fatalf("subdomain allow must not cover parent")
	}

	if err := a.ResetBlock(); err != nil {
		t.Fatal(err)
	}
	if a.store.Get().Block != nil {
		t.Fatal("override not cleared")
	}
	if dec("oneme.ru") != "forward" || dec("ads.example") != "block" {
		t.Fatalf("config not restored")
	}
	if v := a.Block(); v.Source != "config" || len(v.Domains) != 0 {
		t.Fatalf("view after reset = %+v", v)
	}
}

func TestBlockDisabledTurnsOffAll(t *testing.T) {
	a := testBlockApp(t, testBlockConfig())
	if err := a.SetBlock(false, []string{"oneme.ru"}, []string{"manual.example"}); err != nil {
		t.Fatal(err)
	}
	dec := func(name string) string { act, _ := a.res.Policy().Decide(name); return act.String() }
	if dec("ads.example") != "forward" || dec("manual.example") != "forward" {
		t.Fatalf("disabled blocking must drop lists and manual blocks")
	}
	if a.Block().Enabled {
		t.Fatal("view should show disabled")
	}
	if err := a.SetBlock(true, []string{"oneme.ru"}, []string{"manual.example"}); err != nil {
		t.Fatal(err)
	}
	if dec("ads.example") != "block" || dec("manual.example") != "block" {
		t.Fatalf("re-enable failed")
	}
}

func TestBlockConfigURLAllowPreserved(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "allow.txt"), []byte("keep.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testBlockConfig()
	cfg.Dir = dir
	cfg.Block.Lists = []config.ListSource{{Domains: []string{"keep.example"}}}
	cfg.Block.Allow = []config.ListSource{{File: "allow.txt"}}
	a := testBlockApp(t, cfg)
	if err := a.SetBlock(true, []string{}, []string{}); err != nil {
		t.Fatal(err)
	}
	act, _ := a.res.Policy().Decide("keep.example")
	if act.String() != "forward" {
		t.Fatalf("file allow source lost after admin override")
	}
	if v := a.Block(); len(v.Allow) != 0 || len(v.ConfigAllow) != 0 {
		t.Fatalf("view = %+v", v)
	}
}

func TestSetBlockValidationRejectsBadInput(t *testing.T) {
	a := testBlockApp(t, testBlockConfig())
	if err := a.SetBlock(true, []string{"bad domain"}, nil); err == nil {
		t.Fatal("bad domain accepted")
	}
	if err := a.SetBlock(true, nil, []string{"http://example.com"}); err == nil {
		t.Fatal("url accepted")
	}
	many := make([]string, 1001)
	for i := range many {
		many[i] = fmt.Sprintf("d%d.example", i)
	}
	if err := a.SetBlock(true, many, nil); err == nil || !strings.Contains(err.Error(), "1000") {
		t.Fatalf("limit err = %v", err)
	}
	if a.store.Get().Block != nil {
		t.Fatalf("bad save changed store: %+v", a.store.Get().Block)
	}
	if act, _ := a.res.Policy().Decide("ads.example"); act.String() != "block" {
		t.Fatal("bad save changed policy")
	}

	if err := a.SetBlock(true, []string{"Example.COM.", "example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if ov := a.store.Get().Block; ov == nil || !slices.Equal(ov.Allow, []string{"example.com"}) {
		t.Fatalf("normalize/dedupe failed: %+v", ov)
	}
}

func TestBlockInvalidOverrideFallsBackToConfig(t *testing.T) {
	a := testBlockApp(t, testBlockConfig())
	if _, err := a.store.Update(func(d *state.Data) error {
		d.Block = &state.BlockOverride{Enabled: false, Allow: []string{"not a domain"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.applyBlockLocked(); err != nil {
		t.Fatal(err)
	}
	v := a.Block()
	if v.OverrideInvalid == "" || v.Source != "config" || !v.Enabled || !slices.Equal(v.Allow, []string{"oneme.ru"}) || !v.ConfigEnabled {
		t.Fatalf("view = %+v", v)
	}
	if act, _ := a.res.Policy().Decide("ads.example"); act.String() != "block" {
		t.Fatal("fallback policy wrong")
	}
}

func TestSetBlockConcurrent(t *testing.T) {
	a := testBlockApp(t, testBlockConfig())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = a.SetBlock(i%2 == 0, []string{"oneme.ru"}, []string{fmt.Sprintf("m%d.example", i)})
			_ = a.Block()
		}(i)
	}
	wg.Wait()
	_ = a.Block()
}
