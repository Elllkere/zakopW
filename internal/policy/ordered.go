package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Rule is one ordered alternative. Its conditions are independent (OR).
type Rule struct {
	Name            string   `json:"name"`
	Action          string   `json:"action"`
	Connection      string   `json:"connection,omitempty"`
	Disabled        bool     `json:"disabled,omitempty"`
	Processes       []string `json:"processes"`
	ProcessBypass   []string `json:"processBypass,omitempty"`
	Domains         []string `json:"domains"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
	Prefixes        []string `json:"prefixes"`
}

var connectionID = regexp.MustCompile("^[0-9a-f]{24}$")

// ConnectionIDs returns each pinned catalog entry once, in first-use order.
func ConnectionIDs(rules []Rule) []string {
	var ids []string
	seen := make(map[string]bool)
	for _, r := range rules {
		if r.Connection != "" && !seen[r.Connection] {
			seen[r.Connection] = true
			ids = append(ids, r.Connection)
		}
	}
	return ids
}

func activeDomains(values []string) []string {
	var active []string
	for _, value := range values {
		if !pausedDomain(value) {
			active = append(active, value)
		}
	}
	return active
}

// Keep the stored slices intact so editing and export retain paused entries.
func (r Rule) effective() Rule {
	hasDomains := len(r.Domains) > 0
	r.Domains = activeDomains(r.Domains)
	r.ProcessBypass = activeDomains(r.ProcessBypass)
	r.ExcludedDomains = activeDomains(r.ExcludedDomains)
	if len(r.Domains) == 0 && hasDomains {
		r.ExcludedDomains = nil
		r.Disabled = r.Disabled || len(r.Processes)+len(r.Prefixes) == 0
	}
	return r
}

// ActiveRules keeps the order and returns an explicit empty list when all
// rules are off. A nil list would select the legacy configuration format.
func ActiveRules(rules []Rule) []Rule {
	active := make([]Rule, 0, len(rules))
	for _, r := range rules {
		r = r.effective()
		if !r.Disabled {
			active = append(active, r)
		}
	}
	return active
}

// RoutingRules projects stored rules onto the current session without
// changing the bindings that will be restored in advanced mode.
func RoutingRules(rules []Rule, advanced bool) []Rule {
	active := ActiveRules(rules)
	if !advanced {
		clearConnections(active)
	}
	return active
}

func clearConnections(rules []Rule) {
	for i := range rules {
		rules[i].Connection = ""
	}
}

func bare(s string) bool { return !strings.ContainsAny(s, "\\/:") }

// These destinations are matched only on already captured process flows.
// Never add them to the system routes or the FakeDNS domain union.
func (r Rule) processDestinations() (names, ips []string) {
	for _, s := range r.ProcessBypass {
		if _, err := netip.ParseAddr(s); err == nil || strings.Contains(s, "/") {
			ips = append(ips, s)
		} else {
			names = append(names, s)
		}
	}
	return
}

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
	var filtered bool
	var bypass Prefixes
	effective := make([]Rule, len(rules))
	lastCapture := -1
	for i, original := range rules {
		r := original.effective()
		effective[i] = r
		if !r.Disabled && r.Action != "direct" {
			lastCapture = i
		}
	}
	// The capture union is independent from the ordered core actions.
	// Direct-only EXEs and IP ranges require no route or redirect of their own.
	active := make([]Rule, 0, len(rules))
	for i, r := range effective {
		bad := func(reason string) (Plan, error) { return Plan{}, fmt.Errorf("Правило %d. %s", i+1, reason) }
		if r.Action != "proxy" && r.Action != "direct" && r.Action != "block" {
			return bad("Выберите действие.")
		}
		if r.Connection != "" && (r.Action != "proxy" || !connectionID.MatchString(r.Connection)) {
			return bad("Проверьте подключение правила.")
		}
		if len(r.ExcludedDomains) > 0 && len(r.Domains) == 0 {
			return bad("Для исключений заполните поле «Домены».")
		}
		if len(r.ProcessBypass) > 0 {
			if len(r.Processes) == 0 || r.Action != "proxy" {
				return bad("Для обхода прокси укажите процессы и выберите «Прокси».")
			}
			names, ips := r.processDestinations()
			for _, s := range names {
				if _, err := parseExpression(s); err != nil {
					return bad(err.Error())
				}
			}
			if len(ips) > 0 {
				check := c
				check.Processes, check.Prefixes, check.DNS = nil, ips, DNSSettings{}
				if _, err := Compile(check); err != nil {
					return bad("Проверьте IP и подсети для обхода прокси.")
				}
			}
		}
		if len(r.Processes)+len(rules[i].Domains)+len(r.Prefixes) == 0 {
			return bad("Добавьте хотя бы одно условие.")
		}
		if len(r.Name) > 512 {
			return bad("Слишком длинное название.")
		}
		for _, raw := range r.ExcludedDomains {
			if _, err := parseExpression(raw); err != nil {
				return bad("Исключения. " + err.Error())
			}
		}
		if r.Disabled {
			continue
		}
		active = append(active, r)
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
		if i <= lastCapture && len(r.ExcludedDomains) != 0 {
			filtered = true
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
			// Check the direct resolver only against the final capture union.
			check.DNS = DNSSettings{}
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
	p.Rules = active
	p.Domains = selected
	for _, x := range parsed {
		p.addDomain(x)
	}
	if filtered {
		// NRPT still uses the positive union above. FakeDNS must keep each
		// rule's exceptions paired with its own positives, even on overlap.
		for _, r := range effective[:lastCapture+1] {
			if !r.Disabled {
				p.filteredDNS = append(p.filteredDNS, r.xrayDomains()...)
			}
		}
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
