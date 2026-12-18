package policy

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestKeywordScope(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		names []string
		field string
	}{
		{"goog", []string{"."}, "domain_keyword"},
		{"Google.COM", []string{"."}, "domain_keyword"},
		{"keyword:cloud", []string{"."}, "domain_keyword"},
		{"starts:auth.", []string{"."}, "domain_regex"},
		{"ends:.site", []string{"."}, "domain_regex"},
		{"equal:google.com", []string{"google.com"}, "domain"},
		{"full:google.com", []string{"google.com"}, "domain"},
		{"domain:google.com", []string{".google.com", "google.com"}, "domain_suffix"},
		{"*.google.com", []string{".google.com"}, "domain_suffix"},
	} {
		c := orderedConfig(Rule{Action: "proxy", Domains: []string{tc.raw}})
		p, e := Compile(c)
		if e != nil || !slices.Equal(p.DNSNamespaces(), tc.names) {
			t.Errorf("%s %v %v", tc.raw, p.DNSNamespaces(), e)
			continue
		}
		set, _ := p.DomainSet()
		route := p.Core()["route"].(Object)["rules"].([]Object)[1]
		if set["rules"].([]Object)[0][tc.field] == nil || route[tc.field] == nil {
			t.Errorf("%s: %v %v", tc.raw, set, route)
		}
	}
	for _, raw := range []string{"equal:goog", "unknown:abc", "keyword:", "starts:.*", "https://google.com", "google.com/path"} {
		if _, e := Compile(orderedConfig(Rule{Action: "block", Domains: []string{raw}})); e == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
func TestOldDomainScopeIsPreserved(t *testing.T) {
	c := orderedConfig(Rule{Action: "proxy", Domains: []string{"example.org", "*.cdn.test"}})
	for _, tc := range []struct {
		syntax string
		want   []string
	}{{"", []string{".cdn.test", "example.org"}}, {DomainSyntax, []string{"."}}} {
		c.DomainSyntax = tc.syntax
		b, e := json.Marshal(c)
		if e != nil {
			t.Fatal(e)
		}
		p, e := Parse(b)
		if e != nil || !slices.Equal(p.DNSNamespaces(), tc.want) {
			t.Fatal(e, p.DNSNamespaces())
		}
	}
}
