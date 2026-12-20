package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestKeywordScope(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		names []string
		field string
	}{
		{"goog", []string{"."}, "keyword:"},
		{"Google.COM", []string{"."}, "keyword:"},
		{"keyword:cloud", []string{"."}, "keyword:"},
		{"starts:auth.", []string{"."}, "regexp:"},
		{"ends:.site", []string{"."}, "regexp:"},
		{"equal:google.com", []string{"google.com"}, "full:"},
		{"full:google.com", []string{"google.com"}, "full:"},
		{"domain:google.com", []string{".google.com", "google.com"}, "domain:"},
		{"*.google.com", []string{".google.com"}, "regexp:"},
	} {
		c := orderedConfig(Rule{Action: "proxy", Domains: []string{tc.raw}})
		p, e := Compile(c)
		if e != nil || !slices.Equal(p.DNSNamespaces(), tc.names) {
			t.Errorf("%s %v %v", tc.raw, p.DNSNamespaces(), e)
			continue
		}
		set := p.XrayDomains()
		rows, _, _ := p.XrayRules()
		if len(set) != 1 || !strings.HasPrefix(set[0], tc.field) || !slices.Equal(rows[0]["domain"].([]string), set) {
			t.Errorf("%s: %v %v", tc.raw, set, rows)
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
