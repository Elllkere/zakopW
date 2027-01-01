package policy

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Windows DNS Client can resolve an application's names from a shared
// service. A manual resolver therefore needs the root namespace even for
// process-only rules. FakeDNS still uses just the matching domain rules.
func (p Plan) DNSNamespaces() []string {
	if (p.Mode == "selective" && p.DNS.manual()) || len(p.Keywords)+len(p.Patterns) > 0 {
		return []string{"."}
	}
	names := slices.Clone(p.Exact)
	for _, name := range p.Suffix {
		names = append(names, name, "."+name)
	}
	for _, name := range p.Subdomains {
		names = append(names, "."+name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

type Object = map[string]any

// Managed selective sessions only need a loopback listener and a DNS
// lease when Windows must actually send queries to the core.
func (p Plan) NeedsLocalDNS() bool {
	return p.Mode == "selective" && len(p.DNSNamespaces()) != 0
}

func (p Plan) SameDomains(other Plan) bool {
	return slices.Equal(p.Domains, other.Domains) && slices.Equal(p.filteredDNS, other.filteredDNS)
}

func (p Plan) DomainMarker() string {
	names := p.Domains
	if p.filteredDNS != nil {
		names = p.filteredDNS
	}
	hash := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return fmt.Sprintf("zw-%x.invalid", hash[:12])
}

// Keep reserved pools routed across empty domain lists for cached FakeIPs.
func (p Plan) LiveDNS() (Plan, error) {
	if !p.WFP() || len(p.DNSNamespaces()) > 64 {
		return Plan{}, fmt.Errorf("require WFP with at most 64 DNS namespaces")
	}
	if len(p.Domains) == 0 {
		p.Routes = Compact(append(slices.Clone(p.Routes), netip.MustParsePrefix(p.FakeRange4()), netip.MustParsePrefix(Fake6)))
	}
	if len(p.Routes) > 256 {
		return Plan{}, fmt.Errorf("too many destination rules")
	}
	return p, nil
}
