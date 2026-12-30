package lists

import "testing"

func TestMatchedRulePriority(t *testing.T) {
	r := NewRules()
	for _, line := range []string{`regexp:^cdn[0-9]+`, "keyword:music", "example.org", "music.example.org", "full:cdn1.music.example.org"} {
		r.Add(ParseLine(line)[0], line)
	}
	for name, want := range map[string]string{
		"cdn1.music.example.org": "full:cdn1.music.example.org",
		"cdn2.music.example.org": "music.example.org",
		"cdn2.example.org":       "example.org",
		"cdn2.music.example.net": "keyword:music",
		"cdn2.example.net":       `regexp:^cdn[0-9]+`,
		"other.example.net":      "",
	} {
		tag, ok := r.Match(name)
		if got := r.MatchedRule(name); got != want || tag != want || ok != (want != "") {
			t.Errorf("%s: matched %q, tag %q, ok %v; want %q", name, got, tag, ok, want)
		}
	}
}

func TestParseDomain(t *testing.T) {
	good := map[string]string{
		"example.com":            "example.com",
		" Example.COM. ":         "example.com",
		"||sub.example.com^":     "sub.example.com",
		"=example.com":           "example.com",
		"full:a.b":               "a.b",
		"domain:sub.example.com": "sub.example.com",
		"*.example.com":          "example.com",
	}
	for in, want := range good {
		got, err := ParseDomain(in)
		if err != nil || got != want {
			t.Errorf("ParseDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "localhost", "http://example.com", "keyword:ads", "regexp:ads.*", "example.com other.com", "0.0.0.0"}
	for _, in := range bad {
		if got, err := ParseDomain(in); err == nil {
			t.Errorf("ParseDomain(%q) = %q, want error", in, got)
		}
	}
}

func TestSingleDomain(t *testing.T) {
	for _, s := range []string{"domain:first.example second.example", "full:first.example second.example", "0.0.0.0 first.example"} {
		if d, err := ParseDomain(s); err == nil {
			t.Errorf("%q silently reduced to %q", s, d)
		}
	}
}
