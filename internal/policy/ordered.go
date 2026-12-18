package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Rule is one ordered alternative. Its conditions are independent (OR).
type Rule struct {
	Name      string   `json:"name"`
	Action    string   `json:"action"`
	Processes []string `json:"processes"`
	Domains   []string `json:"domains"`
	Prefixes  []string `json:"prefixes"`
}

func bare(s string) bool { return !strings.ContainsAny(s, "\\/:") }

func compileOrdered(c Config) (Plan, error) {
	rules := c.Rules
	if c.Mode != "selective" || c.Process != "" || c.Processes != nil || len(c.Domains)+len(c.Prefixes) > 0 || len(rules) > 512 {
		return Plan{}, fmt.Errorf("ожидается до 512 выборочных правил без старых полей")
	}
	c.Rules = nil
	c.Processes = []string{}
	names := []string{}
	apps := map[string]bool{}
	domains := map[expression]bool{}
	var selected []string
	var parsed []expression
	var bypass Prefixes
	lastCapture := -1
	for i, r := range rules {
		if r.Action != "direct" {
			lastCapture = i
		}
	}
	// The capture union is independent from the ordered core actions.
	// Direct-only EXEs and IP ranges require no route or redirect of their own.
	for i, r := range rules {
		bad := func(reason string) (Plan, error) { return Plan{}, fmt.Errorf("Правило %d. %s", i+1, reason) }
		if r.Action != "proxy" && r.Action != "direct" && r.Action != "block" {
			return bad("Выберите действие.")
		}
		if len(r.Processes)+len(r.Domains)+len(r.Prefixes) == 0 {
			return bad("Добавьте хотя бы одно условие.")
		}
		if len(r.Name) > 512 {
			return bad("Слишком длинное название.")
		}
		for _, s := range r.Processes {
			path := s
			if bare(s) {
				path = "C:\\" + s
			}
			if strings.TrimSpace(s) != s || strings.EqualFold(s, ".exe") || strings.HasSuffix(strings.ToLower(path), "\\zakopw-desktop.exe") {
				return bad("Недопустимое имя приложения.")
			}
			check := c
			check.Domains = nil
			check.Prefixes = nil
			check.Processes = []string{path}
			if _, e := Compile(check); e != nil {
				return bad("Нужно имя с расширением .exe или полный локальный путь.")
			}
			k := strings.ToLower(s)
			if apps[k] {
				continue
			}
			apps[k] = true
			if r.Action != "direct" {
				if bare(s) {
					names = append(names, k)
				} else {
					c.Processes = append(c.Processes, s)
				}
			}
		}
		for _, s := range r.Domains {
			x, e := parseExpression(s)
			if e != nil {
				return bad(e.Error())
			}
			if i <= lastCapture && !domains[x] {
				domains[x] = true
				parsed = append(parsed, x)
				selected = append(selected, s)
			}
		}
		if len(r.Prefixes) > 0 {
			check := c
			check.Processes = nil
			check.Domains = nil
			check.Prefixes = r.Prefixes
			checked, e := Compile(check)
			if e != nil {
				return bad("Проверьте IP и CIDR. Служебные адреса и пересечения с узлом подключения запрещены.")
			}
			if r.Action == "direct" {
				bypass = Compact(append(bypass, checked.Routes...))
			} else {
				// Exclude only earlier direct ranges. WFP may still supply a
				// process-selected flow, so retain every action in orderedCore.
				for _, prefix := range checked.Routes {
					if !appendCaptured(prefix, bypass, &c.Prefixes) {
						return bad("Слишком много маршрутов после исключений.")
					}
				}
			}
		}
	}
	if len(names)+len(c.Processes) > 32 {
		return Plan{}, fmt.Errorf("Допускается до 32 приложений.")
	}
	p, e := Compile(c)
	if e != nil {
		return Plan{}, e
	}
	p.Rules = rules
	p.Domains = selected
	for _, x := range parsed {
		p.addDomain(x)
	}
	if len(selected) > 0 {
		p.Routes = Compact(append(p.Routes, netip.MustParsePrefix(p.FakeRange4()), netip.MustParsePrefix(Fake6)))
		if len(p.Routes) > 256 {
			return Plan{}, fmt.Errorf("Слишком много маршрутов.")
		}
	}
	p.ProcessNames = names
	return p, nil
}

// Subtract a sorted, disjoint prefix set without ever broadening a route.
func appendCaptured(p netip.Prefix, bypass Prefixes, dst *[]string) bool {
	if bits := bypass.CoveringBits(p.Addr()); bits >= 0 && bits <= p.Bits() {
		return true
	}
	for _, b := range bypass {
		if !p.Overlaps(b) {
			continue
		}
		n := p.Bits()
		if n >= p.Addr().BitLen() {
			return true
		}
		buf := p.Addr().AsSlice()
		buf[n/8] |= 0x80 >> uint(n%8)
		right, _ := netip.AddrFromSlice(buf)
		return appendCaptured(netip.PrefixFrom(p.Addr(), n+1), bypass, dst) && appendCaptured(netip.PrefixFrom(right, n+1), bypass, dst)
	}
	*dst = append(*dst, p.String())
	return len(*dst) <= 65536
}

func processPattern(s string) string {
	if bare(s) {
		return `(?i)(?:^|[\\/])` + regexp.QuoteMeta(s) + "$"
	}
	return "(?i)^" + regexp.QuoteMeta(s) + "$"
}

// Adjacent terminating clauses with the same action implement OR. Never put
// process_path_regex and ip_cidr together in one default (AND) rule.
func (p Plan) orderedCore(route Object, out []Object) []Object {
	rows, _ := route["rules"].([]Object)
	direct, resolve, blockProcess := false, false, false
	for i, r := range p.Rules {
		emit := func(row Object) {
			switch r.Action {
			case "proxy":
				row["action"] = "route"
				row["outbound"] = "upstream"
			case "block":
				row["action"] = "reject"
			case "direct":
				row["action"] = "route"
				row["outbound"] = "bypass"
				direct = true
			}
			rows = append(rows, row)
		}
		if len(r.Processes) > 0 {
			blockProcess = blockProcess || r.Action == "block"
			expr := []string{}
			for _, s := range r.Processes {
				expr = append(expr, processPattern(s))
			}
			emit(Object{"process_path_regex": expr})
		}
		if len(r.Domains) > 0 {
			var match Plan
			for _, s := range r.Domains {
				x, _ := parseExpression(s)
				match.addDomain(x)
			}
			row := Object{}
			match.domainFields(row)
			emit(row)
		}
		if len(r.Prefixes) > 0 {
			// A previous IP action must also get a chance before a later FakeIP
			// domain. Resolve only when the action could actually change.
			if !resolve {
				for _, later := range p.Rules[i+1:] {
					if len(later.Domains) > 0 && later.Action != r.Action {
						rows = append(rows, Object{"action": "resolve", "server": "real"})
						resolve = true
						break
					}
				}
			}
			cidrs := []string{}
			for _, raw := range r.Prefixes {
				if a, e := netip.ParseAddr(raw); e == nil {
					raw = netip.PrefixFrom(a, a.BitLen()).String()
				}
				cidrs = append(cidrs, raw)
			}
			emit(Object{"ip_cidr": cidrs})
		}
	}
	if direct {
		// Bind direct egress to the physical default instead of following a more
		// specific TUN route when a process exception overlaps a captured CIDR.
		route["auto_detect_interface"] = true
		out = append(out, Object{"type": "direct", "tag": "bypass"})
	}
	// A WFP-selected flow whose owner vanished must not silently fall
	// through to the upstream when process blocking is configured.
	if blockProcess {
		rows = append(rows, Object{"action": "reject"})
	}
	route["rules"] = rows
	return out
}
