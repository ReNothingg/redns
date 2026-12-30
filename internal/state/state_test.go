package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpstreamOverrideRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(func(d *Data) error {
		d.Upstream = &UpstreamOverride{Servers: []string{"8.8.8.8", "1.1.1.1"}, Fallback: []string{"9.9.9.9"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	u := s2.Get().Upstream
	if u == nil || len(u.Servers) != 2 || u.Servers[0] != "8.8.8.8" || len(u.Fallback) != 1 || u.Fallback[0] != "9.9.9.9" {
		t.Fatalf("upstream = %+v", u)
	}
}

func TestLegacyStateWithoutUpstream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"tokens":[],"revoked":[],"bans":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get().Upstream != nil {
		t.Fatal("upstream should be nil")
	}
}

func TestCloneCopiesUpstream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(func(d *Data) error {
		d.Upstream = &UpstreamOverride{Servers: []string{"8.8.8.8"}, Fallback: []string{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := s.Get()
	got.Upstream.Servers[0] = "changed"
	if again := s.Get(); again.Upstream.Servers[0] != "8.8.8.8" {
		t.Fatalf("store mutated through clone: %+v", again.Upstream)
	}
}

func TestMalformedUpstreamTolerated(t *testing.T) {
	cases := []string{
		`{"upstream":{"servers":"8.8.8.8"}}`,
		`{"upstream":[]}`,
		`{"upstream":{"fallback":"9.9.9.9"}}`,
	}
	for _, raw := range cases {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path)
		if err != nil {
			t.Fatalf("open %s: %v", raw, err)
		}
		d := s.Get()
		if d.Upstream != nil || d.UpstreamInvalid == "" {
			t.Fatalf("%s: data = %+v", raw, d)
		}
	}
}

func TestMalformedUpstreamClearedBySave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"tokens":[],"revoked":[],"bans":[],"upstream":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(func(d *Data) error {
		d.Upstream = &UpstreamOverride{Servers: []string{"1.1.1.1"}, Fallback: []string{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d := s.Get()
	if d.UpstreamInvalid != "" || d.Upstream == nil || d.Upstream.Servers[0] != "1.1.1.1" {
		t.Fatalf("data = %+v", d)
	}
}

func TestBlockOverrideRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(func(d *Data) error {
		d.Block = &BlockOverride{Enabled: true, Allow: []string{"oneme.ru"}, Domains: []string{"ads.example.com"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b := s2.Get().Block
	if b == nil || !b.Enabled || len(b.Allow) != 1 || b.Allow[0] != "oneme.ru" ||
		len(b.Domains) != 1 || b.Domains[0] != "ads.example.com" {
		t.Fatalf("block = %+v", b)
	}
}

func TestLegacyStateWithoutBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"tokens":[],"revoked":[],"bans":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Get().Block != nil {
		t.Fatal("block should be nil")
	}
}

func TestCloneCopiesBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(func(d *Data) error {
		d.Block = &BlockOverride{Enabled: true, Allow: []string{"oneme.ru"}, Domains: []string{}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := s.Get()
	got.Block.Allow[0] = "changed"
	if again := s.Get(); again.Block.Allow[0] != "oneme.ru" {
		t.Fatalf("store mutated through clone: %+v", again.Block)
	}
}

func TestMalformedBlockTolerated(t *testing.T) {
	cases := []string{
		`{"block":[]}`,
		`{"block":{}}`,
		`{"block":{"enabled":null}}`,
		`{"block":{"enabled":"yes"}}`,
		`{"block":{"allow":"oneme.ru"}}`,
	}
	for _, raw := range cases {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path)
		if err != nil {
			t.Fatalf("open %s: %v", raw, err)
		}
		d := s.Get()
		if d.Block != nil || d.BlockInvalid == "" {
			t.Fatalf("%s: data = %+v", raw, d)
		}
	}
}

func TestMalformedBlockClearedBySave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"block":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(func(d *Data) error {
		d.Block = &BlockOverride{Enabled: false, Allow: []string{}, Domains: []string{"ads.example.com"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d := s.Get()
	if d.BlockInvalid != "" || d.Block == nil || d.Block.Domains[0] != "ads.example.com" {
		t.Fatalf("data = %+v", d)
	}
}
