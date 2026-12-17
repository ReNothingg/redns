package lists

import "testing"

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
