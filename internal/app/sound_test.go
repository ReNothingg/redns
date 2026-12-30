package app

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/renothingg/redns/internal/config"
	"github.com/renothingg/redns/internal/dnsx"
)

func TestSoundRoutes(t *testing.T) {
	cfg := config.Default()
	cfg.Dir = "../.."
	cfg.Proxy.Lists = []config.ListSource{{File: "lists/ai.txt"}}
	cfg.Proxy.Exclude = []config.ListSource{{File: "lists/exclude.txt"}}
	cfg.Block.Enabled = false
	p, _, err := BuildPolicy(t.Context(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := App{res: dnsx.NewResolver(dnsx.Options{}, p, nil, nil, nil, nil, nil)}
	handler := a.adminHandler()
	for _, name := range []string{
		"sdmntpritalynorth.oaiusercontent.com",
		"sdmntpreastus2.oaiusercontent.com",
		"sdmntprdenmarkeast.oaiusercontent.com",
		"sdmntprnewregion.oaiusercontent.com",
	} {
		if exit, ok := p.ProxyTarget(name); !ok || exit != "" {
			t.Errorf("SNI %s: allowed=%v exit=%q", name, ok, exit)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "/check?name="+name+".", nil))
		var result map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result["name"] != name || result["action"] != "proxy" || result["rule"] != "oaiusercontent.com" {
			t.Errorf("DNS %s: %v", name, result)
		}
	}
	for _, name := range []string{"sdmntproaiusercontent.com", "sdmntpr.oaiusercontent.com.example"} {
		if act, _ := p.Decide(name); act != dnsx.ActForward {
			t.Errorf("%s: unexpected %v", name, act)
		}
	}
}
