package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/renothingg/redns/internal/audit"
	"github.com/renothingg/redns/internal/dnsx"
)

func testAdmin(t *testing.T, o Options) *admin {
	t.Helper()
	lg, err := audit.Open(filepath.Join(t.TempDir(), "audit.log"), 10)
	if err != nil {
		t.Fatal(err)
	}
	o.Audit = lg
	w := &Web{o: o}
	w.admin = newAdmin(w)
	return w.admin
}

func TestAdminUpstreamsGet(t *testing.T) {
	view := UpstreamView{Servers: []string{"8.8.8.8"}, Fallback: []string{}, Source: "config", ConfigServers: []string{"8.8.8.8"}, ConfigFallback: []string{}, TimeoutMs: 2500}
	a := testAdmin(t, Options{Upstreams: func() UpstreamView { return view }})
	rec := httptest.NewRecorder()
	a.upstreams(rec, httptest.NewRequest(http.MethodGet, "/admin/api/upstreams", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var got UpstreamView
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Source != "config" || len(got.Servers) != 1 || got.Servers[0] != "8.8.8.8" || got.TimeoutMs != 2500 {
		t.Fatalf("view = %+v", got)
	}
}

func TestAdminSaveUpstreams(t *testing.T) {
	var gotServers, gotFallback []string
	view := UpstreamView{Source: "admin"}
	a := testAdmin(t, Options{
		Upstreams: func() UpstreamView { return view },
		SetUpstreams: func(servers, fallback []string) error {
			gotServers, gotFallback = servers, fallback
			view.Servers, view.Fallback = servers, fallback
			return nil
		},
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/upstreams/save", strings.NewReader(`{"servers":["1.1.1.1"],"fallback":["9.9.9.9"]}`))
	a.saveUpstreams(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if len(gotServers) != 1 || gotServers[0] != "1.1.1.1" || len(gotFallback) != 1 || gotFallback[0] != "9.9.9.9" {
		t.Fatalf("args: %v %v", gotServers, gotFallback)
	}

	bad := testAdmin(t, Options{
		Upstreams: func() UpstreamView { return view },
		SetUpstreams: func(servers, fallback []string) error {
			return errors.New(`сервер "8.8.8": некорректный IP`)
		},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/api/upstreams/save", strings.NewReader(`{"servers":["8.8.8"],"fallback":[]}`))
	bad.saveUpstreams(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "8.8.8") {
		t.Fatalf("bad save: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestAdminResetUpstreams(t *testing.T) {
	called := false
	a := testAdmin(t, Options{
		Upstreams: func() UpstreamView { return UpstreamView{Source: "config"} },
		ResetUpstreams: func() error {
			called = true
			return nil
		},
	})
	rec := httptest.NewRecorder()
	a.resetUpstreams(rec, httptest.NewRequest(http.MethodPost, "/admin/api/upstreams/reset", nil))
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("code=%d called=%v", rec.Code, called)
	}
}

func TestAdminTestUpstream(t *testing.T) {
	a := testAdmin(t, Options{ProbeUpstream: func(ctx context.Context, server string) (dnsx.ProbeResult, error) {
		switch server {
		case "good":
			return dnsx.ProbeResult{Source: "1.1.1.1", Rcode: "NOERROR", MS: 12}, nil
		case "srvfail":
			return dnsx.ProbeResult{Source: "9.9.9.9", Rcode: "SERVFAIL", MS: 30}, nil
		default:
			return dnsx.ProbeResult{}, errors.New("connection refused")
		}
	}})
	type probeResp struct {
		OK     bool   `json:"ok"`
		Source string `json:"source"`
		Rcode  string `json:"rcode"`
		MS     int64  `json:"ms"`
		Error  string `json:"error"`
	}
	cases := []struct {
		server string
		ok     bool
		rcode  string
		source string
		ms     int64
		errStr string
	}{
		{"good", true, "NOERROR", "1.1.1.1", 12, ""},
		{"srvfail", false, "SERVFAIL", "9.9.9.9", 30, ""},
		{"down", false, "", "", 0, "connection refused"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/admin/api/upstreams/test", strings.NewReader(`{"server":"`+c.server+`"}`))
		a.testUpstream(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: code=%d", c.server, rec.Code)
		}
		var got probeResp
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.OK != c.ok || got.Rcode != c.rcode || got.Source != c.source || got.MS != c.ms || got.Error != c.errStr {
			t.Errorf("%s: got %+v", c.server, got)
		}
	}
}

func TestAdminBlockGet(t *testing.T) {
	view := BlockView{Enabled: true, Allow: []string{"oneme.ru"}, Domains: []string{}, Source: "config",
		ConfigEnabled: true, ConfigAllow: []string{"oneme.ru"}}
	a := testAdmin(t, Options{Block: func() BlockView { return view }})
	rec := httptest.NewRecorder()
	a.block(rec, httptest.NewRequest(http.MethodGet, "/admin/api/block", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var got BlockView
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Source != "config" || !got.Enabled || len(got.Allow) != 1 || got.Allow[0] != "oneme.ru" {
		t.Fatalf("view = %+v", got)
	}
}

func TestAdminSaveBlock(t *testing.T) {
	var gotEnabled bool
	var gotAllow, gotDomains []string
	view := BlockView{Source: "admin"}
	a := testAdmin(t, Options{
		Block: func() BlockView { return view },
		SetBlock: func(enabled bool, allow, domains []string) error {
			gotEnabled, gotAllow, gotDomains = enabled, allow, domains
			view.Enabled, view.Allow, view.Domains = enabled, allow, domains
			return nil
		},
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/block/save",
		strings.NewReader(`{"enabled":true,"allow":["oneme.ru"],"domains":["ads.example.com"]}`))
	a.saveBlock(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if !gotEnabled || len(gotAllow) != 1 || gotAllow[0] != "oneme.ru" || len(gotDomains) != 1 || gotDomains[0] != "ads.example.com" {
		t.Fatalf("args: %v %v %v", gotEnabled, gotAllow, gotDomains)
	}

	bad := testAdmin(t, Options{
		Block: func() BlockView { return view },
		SetBlock: func(bool, []string, []string) error {
			return errors.New("некорректный домен: \"bad\"")
		},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/api/block/save", strings.NewReader(`{"enabled":true,"allow":["bad"],"domains":[]}`))
	bad.saveBlock(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "домен") {
		t.Fatalf("bad save: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestAdminResetBlock(t *testing.T) {
	called := false
	a := testAdmin(t, Options{
		Block:      func() BlockView { return BlockView{Source: "config"} },
		ResetBlock: func() error { called = true; return nil },
	})
	rec := httptest.NewRecorder()
	a.resetBlock(rec, httptest.NewRequest(http.MethodPost, "/admin/api/block/reset", nil))
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("code=%d called=%v", rec.Code, called)
	}
}

func TestAdminSaveBlockLargePayload(t *testing.T) {
	var gotAllow []string
	a := testAdmin(t, Options{
		Block: func() BlockView { return BlockView{Source: "admin"} },
		SetBlock: func(_ bool, allow, _ []string) error {
			gotAllow = allow
			return nil
		},
	})
	allow := make([]string, 1000)
	for i := range allow {
		allow[i] = fmt.Sprintf("d%d.example.com", i)
	}
	raw, err := json.Marshal(map[string]any{"enabled": true, "allow": allow, "domains": []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 8192 {
		t.Fatalf("payload too small to exercise limit: %d", len(raw))
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/block/save", bytes.NewReader(raw))
	a.saveBlock(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	if len(gotAllow) != 1000 {
		t.Fatalf("allow len = %d", len(gotAllow))
	}
}
