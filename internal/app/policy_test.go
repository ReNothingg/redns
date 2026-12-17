package app

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/renothingg/redns/internal/config"
	"github.com/renothingg/redns/internal/dnsx"
	"github.com/renothingg/redns/internal/lists"
)

func testBlockConfig() *config.Config {
	cfg := config.Default()
	cfg.Hostname = "dns.test"
	cfg.Block.Enabled = true
	cfg.Block.Lists = []config.ListSource{{Domains: []string{"ads.example", "oneme.ru"}}}
	cfg.Block.Allow = []config.ListSource{{Domains: []string{"oneme.ru"}}}
	return cfg
}

func decide(p *dnsx.Policy, name string) string {
	act, _ := p.Decide(name)
	return act.String()
}

func TestBuildPolicyAppliesBlockAndAllow(t *testing.T) {
	cfg := testBlockConfig()
	pol, infos, err := BuildPolicy(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	if decide(pol, "ads.example") != "block" || decide(pol, "sub.ads.example") != "block" {
		t.Fatalf("ads not blocked")
	}
	if decide(pol, "oneme.ru") != "forward" || decide(pol, "api.oneme.ru") != "forward" {
		t.Fatalf("oneme not allowed")
	}
	var kinds []string
	for _, i := range infos {
		kinds = append(kinds, i.Kind)
	}
	slices.Sort(kinds)
	if !slices.Contains(kinds, "block") || !slices.Contains(kinds, "allow") {
		t.Fatalf("infos = %+v", infos)
	}

	cfg.Block.Enabled = false
	pol, infos, err = BuildPolicy(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	if decide(pol, "ads.example") != "forward" {
		t.Fatalf("blocking should be off")
	}
	for _, i := range infos {
		if i.Kind == "block" || i.Kind == "allow" {
			t.Fatalf("disabled block info leaked: %+v", infos)
		}
	}
}

func TestAssemblePolicyWithAdminBlockSettings(t *testing.T) {
	cfg := testBlockConfig()
	base, err := loadBase(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	blk := configEffectiveBlock(cfg)
	blk.allow = []string{}
	blk.domains = []string{"manual.example"}
	blk.source = "admin"
	pol, infos := assemblePolicy(cfg, base, blk)
	if decide(pol, "oneme.ru") != "block" { // inline allow override empty -> config inline allow ignored
		t.Fatalf("oneme should be blocked when allow override is empty")
	}
	if decide(pol, "manual.example") != "block" || decide(pol, "sub.manual.example") != "block" {
		t.Fatalf("manual block not applied")
	}
	if decide(pol, "ads.example") != "block" {
		t.Fatalf("config block lists should stay")
	}
	if len(infos) == 0 || !strings.Contains(infos[len(infos)-1].Source, "admin") {
		t.Fatalf("infos = %+v", infos)
	}
}

func TestAssemblePolicyKeepsURLAllowSources(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "allow.txt"), []byte("keep.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testBlockConfig()
	cfg.Dir = dir
	cfg.Block.Lists = []config.ListSource{{Domains: []string{"keep.example"}}}
	cfg.Block.Allow = []config.ListSource{{File: "allow.txt"}}
	base, err := loadBase(context.Background(), cfg, lists.NewFetcher(""))
	if err != nil {
		t.Fatal(err)
	}
	blk := configEffectiveBlock(cfg)
	blk.allow = []string{}
	blk.source = "admin"
	pol, _ := assemblePolicy(cfg, base, blk)
	if decide(pol, "keep.example") != "forward" {
		t.Fatalf("file allow source must survive admin override")
	}
}
