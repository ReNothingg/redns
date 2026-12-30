package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/renothingg/redns/internal/audit"
	"github.com/renothingg/redns/internal/dnsx"
	"github.com/renothingg/redns/internal/state"
)

func TestUpstreamAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	lg, err := audit.Open(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	var view UpstreamView
	a := testAdmin(t, Options{
		Upstreams: func() UpstreamView { return view },
		SetUpstreams: func(s, f []string) error {
			if err := dnsx.ValidateUpstreams(s, f); err != nil {
				return err
			}
			view.Servers = s
			view.Fallback = f
			return nil
		},
	})
	a.w.o.Audit = lg
	rec := httptest.NewRecorder()
	a.saveUpstreams(rec, httptest.NewRequest("POST", "/admin/api/upstreams/save", strings.NewReader(`{"servers":["https://dns.example/query?token=TEST_ONLY#fragment"]}`)))
	if rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "TEST_ONLY") {
		t.Fatalf("DoH query persisted to audit.log: %s", raw)
	}
}

func TestProbeDiagnostic(t *testing.T) {
	a := testAdmin(t, Options{ProbeUpstream: func(ctx context.Context, s string) (dnsx.ProbeResult, error) {
		return dnsx.ProbeUpstream(ctx, s, time.Second)
	}})
	rec := httptest.NewRecorder()
	a.testUpstream(rec, httptest.NewRequest("POST", "/admin/api/upstreams/test", strings.NewReader(`{"server":"https://user:TEST_ONLY@dns.example/query"}`)))
	if strings.Contains(rec.Body.String(), "TEST_ONLY") {
		t.Fatalf("probe validation error includes rejected credentials: %s", rec.Body)
	}
}

func TestMissingEnabled(t *testing.T) {
	called := false
	a := testAdmin(t, Options{Block: func() BlockView { return BlockView{} }, SetBlock: func(enabled bool, allow, domains []string) error { called = true; return nil }})
	for _, raw := range []string{`{}`, `null`, `{"enabled":null}`, `{"enabled":true}{}`, `{"enabled":true}` + strings.Repeat(" ", 1<<20)} {
		rec := httptest.NewRecorder()
		a.saveBlock(rec, httptest.NewRequest("POST", "/admin/api/block/save", strings.NewReader(raw)))
		if rec.Code != 400 || called {
			t.Fatalf("invalid request returned %d and called SetBlock=%t", rec.Code, called)
		}
	}
}

func TestRouteGuards(t *testing.T) {
	st, err := state.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := testAdmin(t, Options{AdminPublic: func() bool { return true }, PasswordHash: func() string { return "test" }, Store: st})
	for _, path := range []string{"block", "upstreams", "block/save", "block/reset", "upstreams/save", "upstreams/reset", "upstreams/test"} {
		method := "GET"
		if strings.Contains(path, "/") {
			method = "POST"
		}
		req := httptest.NewRequest(method, "/admin/api/"+path, nil)
		if method == "POST" {
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s without header returned %d", path, rec.Code)
			}
		}
		req.Header.Set("X-ReDNS", "1")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without session returned %d", path, rec.Code)
		}
	}
}
