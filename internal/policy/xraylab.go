package policy

import "regexp"

// Use the same parsed expressions for FakeDNS selection and routing.
func (p Plan) XrayDomains() []string {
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
	for i, r := range p.Rules {
		tag := "upstream"
		switch r.Action {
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
		emit("process", r.Processes)
		var domains Plan
		for _, raw := range r.Domains {
			x, _ := parseExpression(raw) // validated by compileOrdered
			domains.addDomain(x)
		}
		emit("domain", domains.XrayDomains())
		emit("ip", r.Prefixes)
		if len(r.Prefixes) > 0 && !resolve {
			for _, later := range p.Rules[i+1:] {
				if len(later.Domains) > 0 && later.Action != r.Action {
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
