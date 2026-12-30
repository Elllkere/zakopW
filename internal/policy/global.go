package policy

import (
	"errors"
	"net/netip"
)

// Only the switch is persisted for the built-in rule.
type GlobalBypass struct {
	RussiaDisabled bool   `json:"russiaDisabled,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
	sessionDomains []string
}

// WithRussiaDomains replaces the service's bundled list for this activation.
// A newer desktop can remove as well as add hosts without replacing Network.
func (g GlobalBypass) WithRussiaDomains(domains []string) (GlobalBypass, error) {
	if len(domains) > 512 {
		return g, errors.New("too many built-in domains")
	}
	for _, s := range domains {
		x, err := parseExpression(s)
		if err != nil || x.kind != "domain" {
			return g, errors.New("invalid built-in domain")
		}
	}
	g.sessionDomains = domains
	return g, nil
}

func (g GlobalBypass) Active() GlobalBypass {
	g.Rules = ActiveRules(g.Rules)
	return g
}

func (g GlobalBypass) Validate(server netip.AddrPort, resolver netip.Addr) error {
	if len(g.Rules) == 0 {
		return nil
	}
	for _, r := range g.Rules {
		if r.Action != "direct" || r.Connection != "" || len(r.ProcessBypass) > 0 {
			return errors.New("В глобальном режиме доступны только прямые исключения.")
		}
	}
	// Reuse condition validation without installing any selective routes.
	_, err := compileOrdered(Config{Mode: "selective", Server: server, Resolver: resolver, Rules: g.Rules})
	return err
}

// RussiaDomains returns a fresh copy for display and routing. A leading dot
// matches the host and its descendants, including the apex itself.
func RussiaDomains() []string {
	return []string{".max.ru", ".oneme.ru", ".gosuslugi.ru", ".okcdn.ru", ".vk.ru", ".vk.com", ".mail.ru"}
}

func (g GlobalBypass) routes() []Object {
	var rules []Rule
	if !g.RussiaDisabled {
		domains := g.sessionDomains
		if domains == nil {
			domains = RussiaDomains()
		}
		rules = append(rules, Rule{Action: "direct", Domains: domains})
	}
	rules = append(rules, ActiveRules(g.Rules)...)
	rows, _, _ := (Plan{Config: Config{Mode: "global", Rules: rules}}).XrayRules()
	for _, row := range rows {
		row["outboundTag"] = "global-direct"
	}
	return rows
}
