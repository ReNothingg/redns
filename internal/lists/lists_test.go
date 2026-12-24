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
