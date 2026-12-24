package policy

import (
	"regexp"
	"strconv"
	"strings"
)

// Only validated literals enter this internal Xray extension. Its delimiter
// cannot occur in a domain, and an unpatched engine rejects the expression.
const exceptSeparator = "(?zakopw-except)"

func domainAlternatives(raw []string) string {
	parts := make([]string, 0, len(raw))
	for _, s := range raw {
		x, _ := parseExpression(s) // validated by compileOrdered
		pattern := regexp.QuoteMeta(x.value)
		switch x.kind {
		case "equal":
			pattern = "^" + pattern + "$"
		case "domain":
			pattern = "(^|[.])" + pattern + "$"
		case "sub":
			pattern = "^.+[.]" + pattern + "$"
		case "starts":
			pattern = "^" + pattern
		case "ends":
			pattern += "$"
		}
		parts = append(parts, pattern)
	}
	return strings.Join(parts, "|")
}

func (r Rule) xrayDomains() []string {
	if len(r.ExcludedDomains) != 0 {
		return []string{"regexp:" + domainAlternatives(r.Domains) + exceptSeparator + domainAlternatives(r.ExcludedDomains)}
	}
	var domains Plan
	for _, raw := range r.Domains {
		x, _ := parseExpression(raw)
		domains.addDomain(x)
	}
	return domains.XrayDomains()
}

// Use the same parsed expressions for FakeDNS selection and routing.
func (p Plan) XrayDomains() []string {
	if p.filteredDNS != nil {
		return p.filteredDNS
	}
	var names []string
	for _, s := range p.Exact {
		names = append(names, "full:"+s)
	}
	for _, s := range p.Suffix {
		names = append(names, "domain:"+s)
	}
	for _, s := range p.Subdomains {
		names = append(names, "regexp:^.+[.]"+regexp.QuoteMeta(s)+"$")
	}
	for _, s := range p.Keywords {
		names = append(names, "keyword:"+s)
	}
	for _, s := range p.Patterns {
		names = append(names, "regexp:"+s)
	}
	return names
}

// Xray combines different fields in a row with AND. Separate, adjacent
// rows preserve OR within one rule and the user's first-match priority.
func (p Plan) XrayRules() (rows []Object, resolve, bypass bool) {
	blockProcess := false
	tags := make(map[string]string, len(p.RuleProxies))
	for i, proxy := range p.RuleProxies {
		tags[proxy.Connection] = "upstream-" + strconv.Itoa(i)
	}
	for i, r := range p.Rules {
		tag := "upstream"
		switch r.Action {
		case "proxy":
			if r.Connection != "" {
				tag = tags[r.Connection]
				if tag == "" {
					tag = "reject"
				}
			}
		case "direct":
			tag, bypass = "bypass", true
		case "block":
			tag = "reject"
			blockProcess = blockProcess || len(r.Processes) > 0
		}
		emit := func(key string, values []string) {
			if len(values) > 0 {
				rows = append(rows, Object{"type": "field", "inboundTag": []string{"capture"}, key: values, "outboundTag": tag})
			}
		}
		if len(r.ProcessBypass) > 0 && len(r.Processes) > 0 && tag != "reject" {
			names, ips := r.processDestinations()
			direct := func(key string, values []string) {
				if len(values) > 0 {
					bypass = true
					rows = append(rows, Object{"type": "field", "inboundTag": []string{"capture"},
						"process": r.Processes, key: values, "outboundTag": "bypass"})
				}
			}
			direct("domain", Rule{Domains: names}.xrayDomains())
			direct("ip", ips)
		}
		// Browsers can send classic DNS themselves instead of using Windows.
		// Keep earlier rules and explicit bypasses ahead of this process match.
		if p.Mode == "selective" && p.DNS.manual() && len(r.Processes) > 0 && r.Action == "proxy" && tag != "reject" {
			rows = append(rows, Object{"type": "field", "inboundTag": []string{"capture"},
				"process": r.Processes, "port": "53", "outboundTag": "dns-out"})
		}
		emit("process", r.Processes)
		emit("domain", r.xrayDomains())
		emit("ip", r.Prefixes)
		if len(r.Prefixes) > 0 && !resolve {
			for _, later := range p.Rules[i+1:] {
				if len(later.Domains) > 0 && (later.Action != r.Action || later.Connection != r.Connection) {
					resolve = true
					break
				}
			}
		}
	}
	if blockProcess {
		rows = append(rows, Object{"type": "field", "inboundTag": []string{"capture"}, "outboundTag": "reject"})
	}
	return
}
