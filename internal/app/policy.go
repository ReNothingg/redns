package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/renothingg/redns/internal/config"
	"github.com/renothingg/redns/internal/dnsx"
	"github.com/renothingg/redns/internal/lists"
)

type ListInfo struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Rules  int    `json:"rules"`
	Stale  bool   `json:"stale,omitempty"`
	Error  string `json:"error,omitempty"`
}

type loaded struct {
	kind  string
	src   config.ListSource
	rules []lists.Rule
	info  ListInfo
	err   error
}

type effectiveBlock struct {
	enabled       bool
	allow         []string
	domains       []string
	source        string
	invalid       string
	configEnabled bool
	configAllow   []string
}

func inlineOnly(s config.ListSource) bool {
	return s.URL == "" && s.File == ""
}

func inlineAllow(b config.Block) []string {
	out := []string{}
	for _, s := range b.Allow {
		if inlineOnly(s) {
			out = append(out, s.Domains...)
		}
	}
	return out
}

func normalizeDomains(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		d, err := lists.ParseDomain(s)
		if err != nil {
			return nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
		if len(out) > 1000 {
			return nil, errors.New("слишком много доменов: максимум 1000")
		}
	}
	return out, nil
}

// Inline Adblock exceptions from config.yaml may be saved unchanged in the UI.
func normalizeAllow(in []string) ([]string, error) {
	domains := make([]string, len(in))
	for i, s := range in {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "@@||") {
			s = s[2:]
		}
		domains[i] = s
	}
	return normalizeDomains(domains)
}

func configEffectiveBlock(cfg *config.Config) effectiveBlock {
	allow := inlineAllow(cfg.Block)
	return effectiveBlock{
		enabled:       cfg.Block.Enabled,
		allow:         allow,
		domains:       []string{},
		source:        "config",
		configEnabled: cfg.Block.Enabled,
		configAllow:   allow,
	}
}

func load(ctx context.Context, cfg *config.Config, f *lists.Fetcher, kind string, s config.ListSource) loaded {
	l := loaded{kind: kind, src: s, info: ListInfo{Kind: kind, Source: s.String()}}
	var body []byte
	switch {
	case s.URL != "":
		b, stale, err := f.Fetch(ctx, s.URL)
		if err != nil {
			l.info.Error = err.Error()
			return l
		}
		body, l.info.Stale = b, stale
	case s.File != "":
		b, err := os.ReadFile(cfg.Resolve(s.File))
		if err != nil {
			l.err = err
			l.info.Error = err.Error()
			return l
		}
		body = b
	default:
		body = []byte(strings.Join(s.Domains, "\n"))
	}
	_ = lists.Parse(bytes.NewReader(body), func(r lists.Rule) { l.rules = append(l.rules, r) })
	l.info.Rules = len(l.rules)
	return l
}

func loadBase(ctx context.Context, cfg *config.Config, f *lists.Fetcher) ([]loaded, error) {
	type job struct {
		kind string
		src  config.ListSource
	}
	var jobs []job
	for _, s := range cfg.Proxy.Lists {
		jobs = append(jobs, job{"proxy", s})
	}
	for _, s := range cfg.Proxy.Exclude {
		jobs = append(jobs, job{"exclude", s})
	}
	for _, s := range cfg.Proxy.Isolate {
		jobs = append(jobs, job{"isolate", s})
	}
	for _, s := range cfg.Block.Lists {
		jobs = append(jobs, job{"block", s})
	}
	for _, s := range cfg.Block.Allow {
		if !inlineOnly(s) {
			jobs = append(jobs, job{"allow", s})
		}
	}
	results := make([]loaded, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			results[i] = load(ctx, cfg, f, j.kind, j.src)
		}(i, j)
	}
	wg.Wait()
	for _, res := range results {
		if res.err != nil && res.kind != "block" && res.kind != "allow" {
			return nil, fmt.Errorf("%s list %s: %w", res.info.Kind, res.info.Source, res.err)
		}
		if res.info.Error != "" {
			slog.Warn("list unavailable", "kind", res.info.Kind, "source", res.info.Source, "err", res.info.Error)
		}
	}
	return results, nil
}

// Preload disabled lists, but require local files only when the effective
// policy uses them. A later enable must check this before persisting the flag.
func checkBlockFiles(base []loaded, enabled bool) error {
	if enabled {
		for _, res := range base {
			if res.err != nil {
				return fmt.Errorf("не удалось загрузить список %s (%s): %w", res.kind, res.info.Source, res.err)
			}
		}
	}
	return nil
}

func assemblePolicy(cfg *config.Config, base []loaded, blk effectiveBlock) (*dnsx.Policy, []ListInfo) {
	p := &dnsx.Policy{
		Host:     cfg.Hostname,
		Proxy:    lists.NewRules(),
		Exclude:  lists.NewRules(),
		Isolate:  lists.NewRules(),
		Allow:    lists.NewRules(),
		Hosts:    map[string][]netip.Addr{},
		AllowAll: cfg.Proxy.AllowAllDomains,
		Canaries: true,
	}
	if blk.enabled {
		p.Block = lists.NewRules()
	}
	var infos []ListInfo
	for _, res := range base {
		switch res.kind {
		case "proxy", "exclude", "isolate":
			infos = append(infos, res.info)
		case "block", "allow":
			if blk.enabled {
				infos = append(infos, res.info)
			}
		}
		via := res.src.Via
		for _, r := range res.rules {
			switch res.kind {
			case "proxy":
				if !r.Exception {
					p.Proxy.Add(r, via)
				}
			case "exclude":
				p.Exclude.Add(r, "")
			case "isolate":
				p.Isolate.Add(r, "")
			case "block":
				if blk.enabled {
					if r.Exception {
						p.Allow.Add(r, "")
					} else {
						p.Block.Add(r, "")
					}
				}
			case "allow":
				if blk.enabled {
					p.Allow.Add(r, "")
				}
			}
		}
	}
	if blk.enabled {
		var domRules, allowRules int
		for _, d := range blk.domains {
			for _, r := range lists.ParseLine(d) {
				if !r.Exception {
					p.Block.Add(r, "")
					domRules++
				}
			}
		}
		for _, d := range blk.allow {
			for _, r := range lists.ParseLine(d) {
				p.Allow.Add(r, "")
				allowRules++
			}
		}
		if len(blk.domains) > 0 {
			infos = append(infos, ListInfo{Kind: "block", Source: fmt.Sprintf("admin(%d)", len(blk.domains)), Rules: domRules})
		}
		if len(blk.allow) > 0 {
			infos = append(infos, ListInfo{Kind: "allow", Source: fmt.Sprintf("inline(%d)", len(blk.allow)), Rules: allowRules})
		}
	}
	for _, h := range cfg.Hosts {
		name := lists.Normalize(h.Name)
		for _, s := range h.IPs {
			if a, err := netip.ParseAddr(s); err == nil {
				p.Hosts[name] = append(p.Hosts[name], a.Unmap())
			}
		}
	}
	return p, infos
}

func BuildPolicy(ctx context.Context, cfg *config.Config, f *lists.Fetcher) (*dnsx.Policy, []ListInfo, error) {
	base, err := loadBase(ctx, cfg, f)
	if err != nil {
		return nil, nil, err
	}
	if err := checkBlockFiles(base, cfg.Block.Enabled); err != nil {
		return nil, nil, err
	}
	pol, infos := assemblePolicy(cfg, base, configEffectiveBlock(cfg))
	return pol, infos, nil
}
