package policy

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestSelectiveProcessDNS(t *testing.T) {
	c := orderedConfig(Rule{Action: "block", Processes: []string{"blocked.exe"}},
		Rule{Action: "proxy", Processes: []string{"chrome.exe"}, ProcessBypass: []string{"domain:except.example"}})
	for _, protocol := range []string{"", "system", "https", "tls", "udp", "tcp"} {
		manual := protocol != "" && protocol != "system"
		c.DNS = DNSSettings{Protocol: protocol}
		if manual {
			c.DNS.Provider, c.DNS.Route = "google", "direct"
		}
		p, err := Compile(c)
		if err != nil {
			t.Fatal(protocol, err)
		}
		p, err = p.LiveDNS()
		if err != nil || len(p.XrayDomains()) != 0 || len(p.Routes) != 2 {
			t.Fatal(protocol, err, p.XrayDomains(), p.Routes)
		}
		var want []string
		if manual {
			want = []string{"."}
		}
		if !slices.Equal(p.DNSNamespaces(), want) {
			t.Fatal(protocol, p.DNSNamespaces())
		}
		rows, _, _ := p.XrayRules()
		found := false
		for i, row := range rows {
			if row["outboundTag"] == "dns-out" {
				if found || i != 2 || rows[0]["outboundTag"] != "reject" || rows[1]["outboundTag"] != "bypass" ||
					rows[i+1]["outboundTag"] != "upstream" || row["port"] != "53" ||
					!reflect.DeepEqual(row["process"], []string{"chrome.exe"}) || !reflect.DeepEqual(row["inboundTag"], []string{"capture"}) {
					t.Fatal(protocol, rows)
				}
				found = true
			}
		}
		if found != manual {
			t.Fatal(protocol, rows)
		}
	}
}

func TestPausedDomains(t *testing.T) {
	stored := []Rule{
		{Action: "block", Domains: []string{"//keyword:ads", ".example.org", "// equal:other.test"},
			ExcludedDomains: []string{"//starts:shop.", "equal:mail.example.org"}},
		{Action: "proxy", Processes: []string{"app.exe"}, Domains: []string{"//.app.test"},
			ExcludedDomains: []string{"starts:cdn."}},
		{Action: "direct", Domains: []string{"outside"}},
		{Action: "proxy", Domains: []string{"//last"}},
	}
	want := []Rule{
		{Action: "block", Domains: []string{".example.org"}, ExcludedDomains: []string{"equal:mail.example.org"}},
		{Action: "proxy", Processes: []string{"app.exe"}},
		stored[2],
	}
	before, _ := json.Marshal(stored)
	p, err := Compile(orderedConfig(stored...))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ActiveRules(stored), want) || !reflect.DeepEqual(p.Rules, want) {
		t.Fatal("paused entries reached the service or routing plan")
	}
	expected, err := Compile(orderedConfig(want...))
	if err != nil || !p.SameDomains(expected) || !slices.Equal(p.DNSNamespaces(), expected.DNSNamespaces()) {
		t.Fatal("paused entries changed DNS scope or filtering", err)
	}
	after, _ := json.Marshal(stored)
	if string(before) != string(after) {
		t.Fatal("compilation changed saved rules")
	}
	off, err := Compile(orderedConfig(stored[3]))
	if err != nil || off.Rules == nil || len(off.Rules)+len(off.Routes)+len(off.DNSNamespaces()) != 0 {
		t.Fatal("pausing the last domain should leave an empty policy", err)
	}
	stored[3].Domains[0] = "last"
	on, err := Compile(orderedConfig(stored[3]))
	if err != nil || !slices.Equal(on.Keywords, []string{"last"}) {
		t.Fatal("domain did not reactivate", err)
	}
}

func TestRuleDomainExclusions(t *testing.T) {
	first := Rule{Action: "block", Domains: []string{"domain:example.org", "goog"},
		ExcludedDomains: []string{"equal:mail.example.org", "starts:ads.", "ends:.dev.example.org",
			"*.cdn.example.org", "domain:shop.example.org", "docs", "full:google.com"}}
	second := Rule{Action: "proxy", Domains: []string{"equal:mail.example.org"}}
	p, err := Compile(orderedConfig(first, second))
	if err != nil {
		t.Fatal(err)
	}
	rows, _, _ := p.XrayRules()
	if len(rows) != 2 || rows[0]["outboundTag"] != "reject" || rows[1]["outboundTag"] != "upstream" {
		t.Fatal(rows)
	}
	filter := rows[0]["domain"].([]string)[0]
	if !slices.Equal(p.XrayDomains(), []string{filter, "full:mail.example.org"}) {
		t.Fatal("FakeDNS lost per-rule scope")
	}
	positive, negative, ok := strings.Cut(strings.TrimPrefix(filter, "regexp:"), exceptSeparator)
	if !ok {
		t.Fatal("missing filter")
	}
	in, out := regexp.MustCompile(positive), regexp.MustCompile(negative)
	for name, want := range map[string]bool{
		"example.org": true, "notexample.org": false, "exampleXorg": false, "google.com": false,
		"mail.example.org": false, "new.mail.example.org": true, "ads.example.org": false,
		"myads.example.org": true, "foo.dev.example.org": false, "cdn.example.org": true,
		"one.cdn.example.org": false, "shop.example.org": false, "uk.shop.example.org": false,
		"mydocs.example.org": false, "google.co.uk": true,
	} {
		if got := in.MatchString(name) && !out.MatchString(name); got != want {
			t.Errorf("%s matched = %v", name, got)
		}
	}
}

func TestDomainExclusionScopeAndChanges(t *testing.T) {
	r := Rule{Action: "proxy", Domains: []string{".example.org"}, ExcludedDomains: []string{"starts:ads."}}
	p, err := Compile(orderedConfig(r))
	if err != nil || !slices.Equal(p.DNSNamespaces(), []string{".example.org", "example.org"}) {
		t.Fatal("exclusions widened DNS scope", err)
	}
	r.ExcludedDomains = []string{"keyword:ads"}
	next, err := Compile(orderedConfig(r))
	if err != nil || p.SameDomains(next) || p.DomainMarker() == next.DomainMarker() {
		t.Fatal("changed exclusion did not invalidate DNS set", err)
	}
	r.Disabled = true
	off, err := Compile(orderedConfig(r))
	if err != nil || len(off.XrayDomains()) != 0 || len(off.DNSNamespaces()) != 0 {
		t.Fatal("disabled rule affected DNS", err)
	}
	for _, invalid := range []Rule{
		{Action: "proxy", Processes: []string{"app.exe"}, ExcludedDomains: r.ExcludedDomains},
		{Action: "direct", Domains: r.Domains, ExcludedDomains: []string{"unknown:test"}},
		{Action: "block", Domains: r.Domains, ExcludedDomains: []string{"starts:.*"}},
	} {
		if _, err := Compile(orderedConfig(invalid)); err == nil {
			t.Fatal("invalid exclusion accepted")
		}
	}
}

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
