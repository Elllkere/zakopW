package policy

import (
	"fmt"
	"regexp"
	"strings"
)

const DomainSyntax = "keyword-v1"

// Files saved before keyword syntax treated bare hosts as exact names.
// Do not silently broaden their DNS scope or route decisions.
func (c *Config) UpgradeDomains() error {
	if c.DomainSyntax == DomainSyntax {
		return nil
	}
	if c.DomainSyntax != "" {
		return fmt.Errorf("unknown domain syntax")
	}
	for i := range c.Rules {
		c.Rules[i].Domains = LegacyDomains(c.Rules[i].Domains)
	}
	c.DomainSyntax = DomainSyntax
	return nil
}
func LegacyDomains(names []string) []string {
	out := make([]string, len(names))
	for i, s := range names {
		if !strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "*.") {
			s = "equal:" + s
		}
		out[i] = s
	}
	return out
}

type expression struct{ kind, value string }

var fragment = regexp.MustCompile("^[a-z0-9._-]{1,253}$")

func parseExpression(raw string) (expression, error) {
	s := strings.ToLower(raw)
	kind, v, prefixed := strings.Cut(s, ":")
	if !prefixed {
		switch {
		case strings.HasPrefix(s, "*."):
			kind, v = "sub", s[2:]
		case strings.HasPrefix(s, "."):
			kind, v = "domain", s[1:]
		default:
			kind, v = "keyword", s
		}
	}
	invalid := fmt.Errorf("Некорректное условие домена «%s».", raw)
	switch kind {
	case "equal", "full", "domain", "sub":
		if kind == "full" {
			kind = "equal"
		}
		v = strings.TrimSuffix(v, ".")
		if strings.HasPrefix(v, ".") || strings.HasPrefix(v, "*") || strings.HasSuffix(v, ".") {
			return expression{}, invalid
		}
		if err := checkHost(v); err != nil {
			return expression{}, invalid
		}
	case "keyword", "starts", "ends":
		if !fragment.MatchString(v) || strings.Trim(v, ".-_") == "" {
			return expression{}, invalid
		}
	default:
		return expression{}, fmt.Errorf("Неизвестный префикс «%s». Допустимы equal, domain, keyword, starts и ends.", kind)
	}
	return expression{kind, v}, nil
}

func (p *Plan) addDomain(x expression) {
	switch x.kind {
	case "equal":
		p.Exact = append(p.Exact, x.value)
	case "domain":
		p.Suffix = append(p.Suffix, x.value)
	case "sub":
		p.Subdomains = append(p.Subdomains, x.value)
	case "keyword":
		p.Keywords = append(p.Keywords, x.value)
	case "starts":
		p.Patterns = append(p.Patterns, "^"+regexp.QuoteMeta(x.value))
	case "ends":
		p.Patterns = append(p.Patterns, regexp.QuoteMeta(x.value)+"$")
	}
}

func (p Plan) domainFields(row Object) {
	if len(p.Exact) > 0 {
		row["domain"] = p.Exact
	}
	suffix := append([]string{}, p.Suffix...)
	for _, s := range p.Subdomains {
		suffix = append(suffix, "."+s)
	}
	if len(suffix) > 0 {
		row["domain_suffix"] = suffix
	}
	if len(p.Keywords) > 0 {
		row["domain_keyword"] = p.Keywords
	}
	if len(p.Patterns) > 0 {
		row["domain_regex"] = p.Patterns
	}
}
