package utils

import "testing"

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"Example.COM":        "example.com",
		"*.example.com":      "example.com",
		"  www.example.com ": "www.example.com",
		"example.com.":       "example.com",
		"*.Example.com.":     "example.com",
		"":                   "",
	}
	for in, want := range cases {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchRoot(t *testing.T) {
	roots := map[string]bool{"example.com": true, "sub.example.org": true}

	cases := []struct {
		domain string
		root   string
		ok     bool
	}{
		{"example.com", "example.com", true},
		{"www.example.com", "example.com", true},
		{"a.b.c.example.com", "example.com", true},
		{"notexample.com", "", false},
		{"example.com.evil.net", "", false},
		{"example.org", "", false},
		{"x.sub.example.org", "sub.example.org", true},
		{"com", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		root, ok := MatchRoot(c.domain, roots)
		if root != c.root || ok != c.ok {
			t.Errorf("MatchRoot(%q) = %q, %v, want %q, %v", c.domain, root, ok, c.root, c.ok)
		}
		if got := IsSubdomain(c.domain, roots); got != c.ok {
			t.Errorf("IsSubdomain(%q) = %v, want %v", c.domain, got, c.ok)
		}
	}

	// An empty root must never match an empty name.
	if IsSubdomain("", map[string]bool{"": true}) {
		t.Error("empty name matched an empty root")
	}
	if IsSubdomain("example.com", nil) {
		t.Error("matched against no roots")
	}
}

func TestStaticLogsFromJSONSkipsInactive(t *testing.T) {
	body := []byte(`{"operators":[{"name":"op","tiled_logs":[
		{"description":"usable","monitoring_url":"https://usable.example/","state":{"usable":{}}},
		{"description":"no state","monitoring_url":"https://nostate.example/"},
		{"description":"retired","monitoring_url":"https://retired.example/","state":{"retired":{}}},
		{"description":"readonly","monitoring_url":"https://readonly.example/","state":{"readonly":{}}},
		{"description":"rejected","monitoring_url":"https://rejected.example/","state":{"rejected":{}}},
		{"description":"no url","state":{"usable":{}}}
	]}]}`)

	logs, err := StaticLogsFromJSON(body)
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, l := range logs {
		names = append(names, l.Name)
	}
	if len(names) != 2 || names[0] != "usable" || names[1] != "no state" {
		t.Errorf("got logs %v, want [usable, no state]", names)
	}
}
