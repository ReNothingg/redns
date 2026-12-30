package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/renothingg/redns/internal/access"
	"github.com/renothingg/redns/internal/asn"
	"github.com/renothingg/redns/internal/audit"
	"github.com/renothingg/redns/internal/certs"
	"github.com/renothingg/redns/internal/config"
	"github.com/renothingg/redns/internal/dnsx"
	"github.com/renothingg/redns/internal/lists"
	"github.com/renothingg/redns/internal/proxy"
	"github.com/renothingg/redns/internal/state"
	"github.com/renothingg/redns/internal/stats"
	"github.com/renothingg/redns/internal/web"
)

type App struct {
	cfg     *config.Config
	version string

	stats    *stats.Stats
	audit    *audit.Log
	store    *state.Store
	access   *access.Access
	accCfg   atomic.Pointer[config.Access]
	pwHash   atomic.Pointer[string]
	adminPub atomic.Bool
	fetcher  *lists.Fetcher
	res      *dnsx.Resolver
	limiter  *dnsx.Limiter
	hints    *proxy.Hints
	proxy    *proxy.Proxy
	certs    *certs.Manager
	fp       *dnsx.Fingerprints
	probes   *dnsx.Probes
	asn      *asn.DB

	infos   atomic.Pointer[[]ListInfo]
	reloadM sync.Mutex

	base   []loaded
	polCfg *config.Config

	upBase atomic.Pointer[upstreamBase]
	upM    sync.Mutex

	dnsServers []*dns.Server
	doq        *dnsx.DoQServer
	httpSrvs   []*http.Server
	locals     []*proxy.Local
}

type upstreamBase struct {
	servers  []string
	fallback []string
	timeout  time.Duration
}

func New(ctx context.Context, cfg *config.Config, version string) (*App, error) {
	a := &App{cfg: cfg, version: version}
	a.stats = stats.New(cfg.Log.QueryLogSize)
	store, err := state.Open(cfg.Resolve(cfg.State))
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", cfg.State, err)
	}
	a.store = store
	a.audit, err = audit.Open(filepath.Join(filepath.Dir(cfg.Resolve(cfg.State)), "audit.log"), 2000)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	accCfg := cfg.Access
	a.accCfg.Store(&accCfg)
	hash := cfg.Admin.PasswordHash
	a.pwHash.Store(&hash)
	a.adminPub.Store(cfg.Admin.Public)
	a.access = access.New(cfg.Hostname, cfg.Access, store.Get())
	a.access.OnBlock(func(p netip.Prefix) {
		a.audit.Warn("Подбор ключа: 10 неверных ключей за 10 минут", p.String(), "")
	})
	a.asn = &asn.DB{}
	a.access.SetASN(a.asn)
	a.access.OnShared(func(label, reason, detail string) {
		action := "Ключ используется одновременно у разных операторов"
		if reason == access.SharedClients {
			action = "Ключом попеременно пользуются разные устройства или программы"
		}
		if detail != "" {
			label += " · " + detail
		}
		a.audit.Warn(action, "", label)
	})
	a.access.OnLock(func(tok, fp, label string) {
		_, _ = a.store.Update(func(d *state.Data) error {
			if _, ok := d.Locks[tok]; ok {
				d.Locks[tok] = fp
			}
			return nil
		})
		a.audit.Info("Ключ привязан к клиенту", "", label)
	}, func(label string, ip netip.Addr) {
		a.audit.Warn("Отклонён чужой клиент с привязанным ключом", ip.String(), label)
	})
	a.fp = dnsx.NewFingerprints()
	a.fetcher = lists.NewFetcher(cfg.Resolve(cfg.Lists.CacheDir))

	a.polCfg = cfg
	base, err := loadBase(ctx, cfg, a.fetcher)
	if err != nil {
		return nil, err
	}
	a.base = base
	blk := a.effectiveBlock(cfg)
	if err := checkBlockFiles(base, blk.enabled); err != nil {
		return nil, err
	}
	pol, infos := assemblePolicy(cfg, base, blk)
	a.infos.Store(&infos)

	a.upBase.Store(&upstreamBase{
		servers:  append([]string(nil), cfg.Upstream.Servers...),
		fallback: append([]string(nil), cfg.Upstream.Fallback...),
		timeout:  cfg.Upstream.Timeout,
	})
	eff := a.effectiveUpstream(a.upBase.Load())
	if eff.invalid != "" {
		slog.Warn("upstream override ignored", "err", eff.invalid)
	}
	up, err := dnsx.NewUpstream(eff.servers, eff.fallback, eff.timeout)
	if err != nil {
		return nil, err
	}
	a.hints = proxy.NewHints(cfg.Proxy.Forwards)
	var v4, v6 netip.Addr
	if cfg.PublicIPv4 != "" {
		v4 = netip.MustParseAddr(cfg.PublicIPv4)
	}
	if cfg.PublicIPv6 != "" {
		v6 = netip.MustParseAddr(cfg.PublicIPv6)
	}
	cache := dnsx.NewCache(cfg.Cache.Size, cfg.Cache.MinTTL, cfg.Cache.MaxTTL, staleWindow(cfg))
	if n, err := cache.Load(a.cachePath()); err != nil {
		slog.Warn("dns cache not restored", "err", err)
	} else if n > 0 {
		slog.Info("dns cache restored", "entries", n)
	}
	a.res = dnsx.NewResolver(dnsx.Options{
		IPv4: v4, IPv6: v6,
		AnswerTTL:  uint32(cfg.Proxy.AnswerTTL / time.Second),
		ECS:        cfg.Upstream.ECS,
		ServeStale: cfg.Cache.ServeStale,
		Optimistic: min(cfg.Cache.Optimistic, staleWindow(cfg)),
		ClientTTL:  uint32(cfg.Cache.ClientTTL / time.Second),
		Prefetch:   cfg.Cache.Prefetch,
	}, pol, cache, up, a.access, a.stats, a.hints)
	a.probes = dnsx.NewProbes()
	a.res.SetProbes(a.probes)
	a.limiter = dnsx.NewLimiter(cfg.Access.RateLimit)

	a.certs, err = certs.New(cfg, a.access)
	if err != nil {
		return nil, err
	}
	var self []netip.Addr
	for _, ip := range []netip.Addr{v4, v6} {
		if ip.IsValid() {
			self = append(self, ip)
		}
	}
	localTLS := proxy.NewLocal(&net.TCPAddr{})
	localHTTP := proxy.NewLocal(&net.TCPAddr{})
	a.locals = []*proxy.Local{localTLS, localHTTP}
	a.proxy = proxy.New(proxy.Options{
		Access:            a.access,
		Policy:            a.res.Policy,
		LookupFamily:      a.res.LookupIPFamily,
		Preconnect:        cfg.Proxy.Preconnect,
		Stats:             a.stats,
		Hints:             a.hints,
		Exits:             cfg.Proxy.Exits,
		Forwards:          cfg.Proxy.Forwards,
		SelfIPs:           self,
		IPv6Egress:        cfg.ProxyIPv6Egress(),
		AllowPrivate:      cfg.Proxy.AllowPrivateDestinations,
		DialTimeout:       cfg.Proxy.DialTimeout,
		HandshakeTimeout:  cfg.Proxy.HandshakeTimeout,
		MaxConns:          cfg.Proxy.MaxConns,
		MaxConnsPerClient: cfg.Proxy.MaxConnsPerClient,
		ConnRate:          cfg.Proxy.ConnRate,
		LocalTLS:          localTLS,
		LocalHTTP:         localHTTP,
	})
	a.res.SetIsolate(a.proxy.Isolate)
	return a, nil
}

func staleWindow(cfg *config.Config) time.Duration {
	if !cfg.Cache.ServeStale {
		return 0
	}
	return cfg.Cache.StaleTTL
}

func (a *App) cachePath() string {
	return filepath.Join(filepath.Dir(a.cfg.Resolve(a.cfg.State)), "dns-cache.gob")
}

func (a *App) Start(ctx context.Context) error {
	cfg := a.cfg
	w := web.New(web.Options{
		Host: cfg.Hostname, IPv4: cfg.PublicIPv4, IPv6: cfg.PublicIPv6,
		Access:  a.access,
		DoH:     &dnsx.DoH{R: a.res, Access: a.access, FP: a.fp},
		Probes:  a.probes,
		Version: a.version,
		Info: func() web.Info {
			p := a.res.Policy()
			return web.Info{ProxyRules: p.Proxy.Len(), BlockRules: p.Block.Len(), CacheSize: a.res.Cache().Len()}
		},
		Proxy:          a.proxy,
		Stats:          a.stats,
		Store:          a.store,
		Apply:          func(d state.Data) { a.access.Update(*a.accCfg.Load(), d) },
		Upstreams:      a.Upstreams,
		SetUpstreams:   a.SetUpstreams,
		ResetUpstreams: a.ResetUpstreams,
		ProbeUpstream:  a.ProbeUpstream,
		Block:          a.Block,
		SetBlock:       a.SetBlock,
		ResetBlock:     a.ResetBlock,
		PasswordHash:   func() string { return *a.pwHash.Load() },
		AdminPublic:    func() bool { return a.adminPub.Load() },
		Audit:          a.audit,
		KeyedDoT:       a.certs.KeyedDoT,
		SessionsPath:   filepath.Join(filepath.Dir(cfg.Resolve(cfg.State)), "admin-sessions.json"),
	})

	httpsSrv := &http.Server{
		Handler:           w.HTTPS(),
		TLSConfig:         a.fp.Wrap(a.certs.TLSConfig()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       10 * time.Minute,
		ErrorLog:          quietLog(),
	}
	httpSrv := &http.Server{
		Handler:           a.certs.HTTPHandler(w.HTTP()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          quietLog(),
	}
	a.httpSrvs = append(a.httpSrvs, httpsSrv, httpSrv)
	go func() { _ = httpsSrv.ServeTLS(a.locals[0], "", "") }()
	go func() { _ = httpSrv.Serve(a.locals[1]) }()

	if cfg.Listen.HTTPS != "" {
		if err := a.proxy.ServeTLS(cfg.Listen.HTTPS); err != nil {
			return fmt.Errorf("listen https %s: %w", cfg.Listen.HTTPS, err)
		}
	}
	if cfg.Listen.HTTP != "" {
		if err := a.proxy.ServeHTTP(cfg.Listen.HTTP); err != nil {
			return fmt.Errorf("listen http %s: %w", cfg.Listen.HTTP, err)
		}
	}
	if err := a.proxy.ServeForwards(""); err != nil {
		return fmt.Errorf("listen forwards: %w", err)
	}
	if cfg.Listen.DNS != "" {
		s, err := dnsx.PlainServers(cfg.Listen.DNS, a.res, a.access, a.limiter)
		if err != nil {
			return fmt.Errorf("listen dns %s: %w", cfg.Listen.DNS, err)
		}
		a.dnsServers = append(a.dnsServers, s...)
	}
	if cfg.Listen.DoT != "" {
		s, err := dnsx.DoTServer(cfg.Listen.DoT, a.certs.TLSConfig(), a.res, a.access, a.fp)
		if err != nil {
			return fmt.Errorf("listen dot %s: %w", cfg.Listen.DoT, err)
		}
		a.dnsServers = append(a.dnsServers, s)
	}
	if cfg.Listen.DoQ != "" {
		s, err := dnsx.NewDoQServer(cfg.Listen.DoQ, a.certs.TLSConfig(), a.res, a.access)
		if err != nil {
			return fmt.Errorf("listen doq %s: %w", cfg.Listen.DoQ, err)
		}
		a.doq = s
	}
	if cfg.Listen.Admin != "" {
		ln, err := net.Listen("tcp", cfg.Listen.Admin)
		if err != nil {
			return fmt.Errorf("listen admin %s: %w", cfg.Listen.Admin, err)
		}
		admin := &http.Server{Handler: a.adminHandler(), ReadHeaderTimeout: 5 * time.Second}
		a.httpSrvs = append(a.httpSrvs, admin)
		go func() { _ = admin.Serve(ln) }()
	}

	a.audit.Info("Сервер запущен", "", a.version)
	go a.certs.Warm(ctx)
	go a.loadASN(ctx)
	go a.maintenance(ctx)
	slog.Info("ReDNS started",
		"host", cfg.Hostname, "ipv4", cfg.PublicIPv4, "ipv6", cfg.PublicIPv6, "mode", cfg.Access.Mode,
		"proxy_rules", a.res.Policy().Proxy.Len(), "block_rules", a.res.Policy().Block.Len())
	return nil
}

func (a *App) maintenance(ctx context.Context) {
	gc := time.NewTicker(time.Minute)
	defer gc.Stop()
	asnRefresh := time.NewTicker(24 * time.Hour)
	defer asnRefresh.Stop()
	var refresh <-chan time.Time
	if a.cfg.Lists.Refresh > 0 {
		t := time.NewTicker(a.cfg.Lists.Refresh)
		defer t.Stop()
		refresh = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-gc.C:
			a.access.GC()
			a.fp.GC()
			a.hints.GC()
			a.proxy.GC()
			a.proxy.GCLimiter()
			a.limiter.GC()
		case <-refresh:
			if err := a.Reload(ctx); err != nil {
				slog.Error("list refresh failed", "err", err)
			}
		case <-asnRefresh.C:
			go a.loadASN(ctx)
		}
	}
}

func (a *App) loadASN(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	body, stale, err := a.fetcher.Fetch(ctx, asn.URL)
	if err != nil {
		slog.Warn("asn table unavailable", "err", err)
		return
	}
	if err := a.asn.Load(body); err != nil {
		slog.Warn("asn table broken", "err", err)
		return
	}
	slog.Info("asn table loaded", "ranges", a.asn.Len(), "stale", stale)
}

func (a *App) Reload(ctx context.Context) error {
	a.reloadM.Lock()
	defer a.reloadM.Unlock()
	cfg, err := config.Load(a.cfg.Path)
	if err != nil {
		return err
	}

	if !slices.Equal(cfg.Proxy.Preconnect, a.cfg.Proxy.Preconnect) {
		return errors.New("proxy.preconnect применяется только перезапуском: sudo systemctl restart redns")
	}
	if !reflect.DeepEqual(cfg.Proxy.Exits, a.cfg.Proxy.Exits) || !reflect.DeepEqual(cfg.Proxy.Forwards, a.cfg.Proxy.Forwards) {
		return errors.New("proxy.exits и proxy.forwards применяются только перезапуском: sudo systemctl restart redns")
	}
	merged := *a.cfg
	merged.Access = cfg.Access
	merged.Proxy.Lists = cfg.Proxy.Lists
	merged.Proxy.Exclude = cfg.Proxy.Exclude
	merged.Proxy.Isolate = cfg.Proxy.Isolate
	merged.Block = cfg.Block
	merged.Hosts = cfg.Hosts
	base, err := loadBase(ctx, &merged, a.fetcher)
	if err != nil {
		return err
	}
	blk := a.effectiveBlock(&merged)
	if err := checkBlockFiles(base, blk.enabled); err != nil {
		return err
	}
	pol, infos := assemblePolicy(&merged, base, blk)
	// Finish fallible work before publishing access, password or policy.
	if err := a.setBaseUpstream(cfg.Upstream.Servers, cfg.Upstream.Fallback, cfg.Upstream.Timeout); err != nil {
		return err
	}
	a.base = base
	a.polCfg = &merged
	accCfg := cfg.Access
	a.accCfg.Store(&accCfg)
	hash := cfg.Admin.PasswordHash
	if old := a.pwHash.Swap(&hash); old != nil && *old != hash {
		a.audit.Warn("Пароль админки сменён, все входы сброшены", "", "")
	}
	a.adminPub.Store(cfg.Admin.Public)
	a.access.Update(cfg.Access, a.store.Get())
	a.res.SetPolicy(pol)
	a.infos.Store(&infos)
	a.audit.Info("Конфиг перечитан", "", "")
	slog.Info("reloaded", "proxy_rules", pol.Proxy.Len(), "block_rules", pol.Block.Len(), "tokens", len(cfg.Access.Tokens))
	return nil
}

func (a *App) effectiveBlock(cfg *config.Config) effectiveBlock {
	eff := configEffectiveBlock(cfg)
	d := a.store.Get()
	if d.BlockInvalid != "" {
		eff.invalid = d.BlockInvalid
		return eff
	}
	if d.Block == nil {
		return eff
	}
	ovAllow, err := normalizeAllow(d.Block.Allow)
	if err != nil {
		eff.invalid = "сохранённые в админке правила блокировки некорректны: " + err.Error()
		return eff
	}
	ovDomains, err := normalizeDomains(d.Block.Domains)
	if err != nil {
		eff.invalid = "сохранённые в админке правила блокировки некорректны: " + err.Error()
		return eff
	}
	eff.enabled = d.Block.Enabled
	eff.allow = ovAllow
	eff.domains = ovDomains
	eff.source = "admin"
	eff.invalid = ""
	return eff
}

func (a *App) Block() web.BlockView {
	a.reloadM.Lock()
	defer a.reloadM.Unlock()
	eff := a.effectiveBlock(a.polCfg)
	return web.BlockView{
		Enabled:         eff.enabled,
		Allow:           append([]string{}, eff.allow...),
		Domains:         append([]string{}, eff.domains...),
		Source:          eff.source,
		ConfigEnabled:   eff.configEnabled,
		ConfigAllow:     append([]string{}, eff.configAllow...),
		OverrideInvalid: eff.invalid,
	}
}

func (a *App) SetBlock(enabled bool, allow, domains []string) error {
	a.reloadM.Lock()
	defer a.reloadM.Unlock()
	allow, err := normalizeAllow(allow)
	if err != nil {
		return err
	}
	domains, err = normalizeDomains(domains)
	if err != nil {
		return err
	}
	if err := checkBlockFiles(a.base, enabled); err != nil {
		return err
	}
	if _, err := a.store.Update(func(d *state.Data) error {
		d.Block = &state.BlockOverride{Enabled: enabled, Allow: allow, Domains: domains}
		d.BlockInvalid = ""
		return nil
	}); err != nil {
		return err
	}
	return a.applyBlockLocked()
}

func (a *App) ResetBlock() error {
	a.reloadM.Lock()
	defer a.reloadM.Unlock()
	if err := checkBlockFiles(a.base, a.polCfg.Block.Enabled); err != nil {
		return err
	}
	if _, err := a.store.Update(func(d *state.Data) error {
		d.Block = nil
		d.BlockInvalid = ""
		return nil
	}); err != nil {
		return err
	}
	return a.applyBlockLocked()
}

func (a *App) applyBlockLocked() error {
	pol, infos := assemblePolicy(a.polCfg, a.base, a.effectiveBlock(a.polCfg))
	a.res.SetPolicy(pol)
	a.infos.Store(&infos)
	return nil
}

type effectiveUpstream struct {
	servers, fallback         []string
	baseServers, baseFallback []string
	timeout                   time.Duration
	source                    string
	invalid                   string
}

func nonNil(s []string) []string {
	out := make([]string, len(s))
	copy(out, s)
	return out
}

func (a *App) effectiveUpstream(base *upstreamBase) effectiveUpstream {
	res := effectiveUpstream{
		servers:      nonNil(base.servers),
		fallback:     nonNil(base.fallback),
		baseServers:  nonNil(base.servers),
		baseFallback: nonNil(base.fallback),
		timeout:      base.timeout,
		source:       "config",
	}
	if d := a.store.Get(); d.UpstreamInvalid != "" {
		res.invalid = d.UpstreamInvalid
	} else if d.Upstream != nil {
		if err := dnsx.ValidateUpstreams(d.Upstream.Servers, d.Upstream.Fallback); err != nil {
			res.invalid = err.Error()
		} else {
			res.servers = nonNil(d.Upstream.Servers)
			res.fallback = nonNil(d.Upstream.Fallback)
			res.source = "admin"
		}
	}
	return res
}

func normalizeServers(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func (a *App) Upstreams() web.UpstreamView {
	a.upM.Lock()
	defer a.upM.Unlock()
	eff := a.effectiveUpstream(a.upBase.Load())
	return web.UpstreamView{
		Servers:         eff.servers,
		Fallback:        eff.fallback,
		Source:          eff.source,
		ConfigServers:   eff.baseServers,
		ConfigFallback:  eff.baseFallback,
		TimeoutMs:       eff.timeout.Milliseconds(),
		OverrideInvalid: eff.invalid,
	}
}

func (a *App) SetUpstreams(servers, fallback []string) error {
	return a.changeUpstreams(&state.UpstreamOverride{
		Servers: normalizeServers(servers), Fallback: normalizeServers(fallback),
	})
}

func (a *App) ResetUpstreams() error {
	// After a failed reload the file on disk may still require the override
	// for a successful restart, even though the in-memory base is valid.
	if a.cfg != nil && a.cfg.Path != "" {
		cfg, err := config.Load(a.cfg.Path)
		if err != nil {
			return errors.New("не удалось прочитать config.yaml, настройки DNS сохранены")
		}
		if err := dnsx.ValidateUpstreams(cfg.Upstream.Servers, cfg.Upstream.Fallback); err != nil {
			return fmt.Errorf("некорректные DNS-серверы в config.yaml: %w", err)
		}
	}
	return a.changeUpstreams(nil)
}

func (a *App) changeUpstreams(override *state.UpstreamOverride) error {
	a.upM.Lock()
	defer a.upM.Unlock()
	base := a.upBase.Load()
	servers, fallback := base.servers, base.fallback
	if override != nil {
		servers, fallback = override.Servers, override.Fallback
	}
	u, err := dnsx.NewUpstream(servers, fallback, base.timeout)
	if err != nil {
		return err
	}
	if _, err := a.store.Update(func(d *state.Data) error {
		d.Upstream = override
		d.UpstreamInvalid = ""
		return nil
	}); err != nil {
		return err
	}
	a.res.SetUpstream(u)
	return nil
}

func (a *App) setBaseUpstream(servers, fallback []string, timeout time.Duration) error {
	// Even with an active override, the reset target must be valid.
	if err := dnsx.ValidateUpstreams(servers, fallback); err != nil {
		return err
	}
	next := &upstreamBase{servers: slices.Clone(servers), fallback: slices.Clone(fallback), timeout: timeout}
	a.upM.Lock()
	defer a.upM.Unlock()
	eff := a.effectiveUpstream(next)
	u, err := dnsx.NewUpstream(eff.servers, eff.fallback, eff.timeout)
	if err != nil {
		return err
	}
	a.res.SetUpstream(u)
	a.upBase.Store(next)
	return nil
}

func (a *App) ProbeUpstream(ctx context.Context, server string) (dnsx.ProbeResult, error) {
	base := a.upBase.Load()
	return dnsx.ProbeUpstream(ctx, strings.TrimSpace(server), base.timeout)
}

func (a *App) Shutdown(ctx context.Context) {
	a.proxy.Close()
	for _, l := range a.locals {
		l.Close()
	}
	for _, s := range a.dnsServers {
		_ = s.ShutdownContext(ctx)
	}
	if a.doq != nil {
		_ = a.doq.Close()
	}
	for _, s := range a.httpSrvs {
		_ = s.Shutdown(ctx)
	}
	if n, err := a.res.Cache().Save(a.cachePath()); err != nil {
		slog.Warn("dns cache not saved", "err", err)
	} else {
		slog.Info("dns cache saved", "entries", n)
	}
}

func (a *App) adminHandler() http.Handler {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		snap := a.stats.Snapshot()
		writeJSON(w, map[string]any{
			"version": a.version, "stats": snap, "cache_entries": a.res.Cache().Len(),
			"proxy_rules": a.res.Policy().Proxy.Len(), "block_rules": a.res.Policy().Block.Len(),
		})
	})
	mux.HandleFunc("/querylog", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 {
			n = 100
		}
		writeJSON(w, map[string]any{"seq": a.stats.Log().Seq(), "entries": a.stats.Log().Recent(n, r.URL.Query().Get("q"))})
	})
	mux.HandleFunc("/clients", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.access.Clients())
	})
	mux.HandleFunc("/lists", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, *a.infos.Load())
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		name := lists.Normalize(r.URL.Query().Get("name"))
		p := a.res.Policy()
		act, exit := p.Decide(name)
		result := map[string]string{"name": name, "action": act.String(), "exit": exit}
		switch act {
		case dnsx.ActProxy:
			result["rule"] = p.Proxy.MatchedRule(name)
		case dnsx.ActBlock:
			result["rule"] = p.Block.MatchedRule(name)
		}
		writeJSON(w, result)
	})
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if err := a.Reload(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{"status": "reloaded"})
	})
	return mux
}

func quietLog() *log.Logger {
	return slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)
}
