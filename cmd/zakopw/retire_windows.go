package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"zakopw/internal/policy"
)

const coreAddr = "127.0.0.1:19091"
const secretEnv = "ZAKOPW_CORE_SECRET"

// Private loopback transport. Ignore any proxy environment variables and
// never follow redirects carrying the per-run management credential.
var sessionClient = http.Client{
	Transport:     &http.Transport{IdleConnTimeout: 5 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type coreFlow struct {
	ID               string
	Upload, Download uint64
	Chains           []string
	Metadata         struct{ Type, Network, SourceIP, SourcePort, DestinationIP, DestinationPort, Host string }
}
type endpoint struct {
	index, app, proto int
	port, peer        uint16
	addr              netip.Addr
}
type retirement struct {
	indices []int
	ids     []string
}

func appMatch(p policy.Plan, path string) bool {
	for _, a := range p.Apps() {
		if strings.EqualFold(a, path) {
			return true
		}
	}
	return false
}
func domainMatch(p policy.Plan, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, v := range p.Exact {
		if name == v {
			return true
		}
	}
	for _, v := range p.Suffix {
		if name == v || strings.HasSuffix(name, "."+v) {
			return true
		}
	}
	for _, v := range p.Subdomains {
		if strings.HasSuffix(name, "."+v) {
			return true
		}
	}
	return false
}
func (ep endpoint) matches(f coreFlow, fake bool) bool {
	m := f.Metadata
	if m.Type != "tun/capture" || (ep.proto == 6 && m.Network != "tcp") || (ep.proto == 17 && m.Network != "udp") ||
		m.SourcePort != fmt.Sprint(ep.port) || m.DestinationPort != fmt.Sprint(ep.peer) {
		return false
	}
	source, e := netip.ParseAddr(m.SourceIP)
	if e != nil || source.Unmap().Is4() != ep.addr.Is4() {
		return false
	}
	if fake {
		return m.Host != ""
	}
	return m.DestinationIP == ep.addr.String()
}
func planRetirement(old, next policy.Plan, paths []string, eps []endpoint, flows []coreFlow) retirement {
	var result retirement
	ids := map[string]bool{}
	fake4, fake6 := netip.MustParsePrefix(old.FakeRange4()), netip.MustParsePrefix(policy.Fake6)
	for _, ep := range eps {
		if !ep.addr.IsGlobalUnicast() || ep.addr.Is4In6() || ep.addr == old.Server.Addr() && ep.peer == old.Server.Port() || ep.addr == old.Resolver && ep.peer == 53 {
			continue
		}
		path := ""
		if ep.app < len(paths) {
			path = paths[ep.app]
		}
		fake := fake4.Contains(ep.addr) || fake6.Contains(ep.addr)
		was := appMatch(old, path) || old.Routes.Contains(ep.addr)
		now := appMatch(next, path) || next.Routes.Contains(ep.addr)
		var matched []coreFlow
		if was && (fake || !now) {
			for _, f := range flows {
				if ep.matches(f, fake) {
					matched = append(matched, f)
				}
			}
		}
		if fake {
			// Never infer a hostname from an ordinary, potentially shared CDN IP.
			// An existing fake address keeps its old mapping in the running core.
			if len(matched) != 1 {
				continue
			}
			name := matched[0].Metadata.Host
			if !domainMatch(old, name) || domainMatch(next, name) {
				continue
			}
		} else if was == now {
			continue
		}
		result.indices = append(result.indices, ep.index)
		for _, f := range matched {
			if !ids[f.ID] {
				ids[f.ID] = true
				result.ids = append(result.ids, f.ID)
			}
		}
	}
	return result
}

type coreSecretKey struct{}

type coreStats struct {
	Connections                []coreFlow
	DownloadTotal, UploadTotal uint64
}

func coreCall(ctx context.Context, id string) ([]coreFlow, error) {
	s, e := coreSnapshot(ctx, id)
	if e != nil || s == nil {
		return nil, e
	}
	return s.Connections, nil
}
func coreSnapshot(ctx context.Context, id string) (*coreStats, error) {
	secret, ok := ctx.Value(coreSecretKey{}).(string)
	if !ok {
		secret = os.Getenv(secretEnv)
	}
	if secret == "" {
		return nil, fmt.Errorf("missing guest core secret")
	}
	method, url := "GET", "http://"+coreAddr+"/connections"
	if id != "" {
		if len(id) != 36 || strings.Trim(id, "0123456789abcdefABCDEF-") != "" {
			return nil, fmt.Errorf("invalid core session ID")
		}
		method = "DELETE"
		url += "/" + id
	}
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	res, err := sessionClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if method == "DELETE" && res.StatusCode == 204 {
		return nil, nil
	}
	if res.StatusCode != 200 || method != "GET" {
		return nil, fmt.Errorf("core %s returned %d", method, res.StatusCode)
	}
	var snapshot coreStats
	if err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&snapshot); err != nil {
		return nil, err
	}
	return &snapshot, nil
}
func (l *wfpLease) snapshot(old, next policy.Plan) ([]string, []endpoint, error) {
	paths := append(append([]string{}, old.Apps()...), next.Apps()...)
	var b strings.Builder
	fmt.Fprintf(&b, "S%d\n", len(paths))
	for _, path := range paths {
		fmt.Fprintln(&b, path)
	}
	if _, e := io.WriteString(l.input, b.String()); e != nil {
		return nil, nil, e
	}
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	var eps []endpoint
	for {
		select {
		case <-timer.C:
			return nil, nil, fmt.Errorf("endpoint snapshot timeout")
		case line := <-l.replies:
			if line == "SNAPSHOT" {
				return paths, eps, nil
			}
			var ep endpoint
			var addr string
			_, e := fmt.Sscanf(line, "FLOW %d %d %d %d %s %d", &ep.index, &ep.app, &ep.proto, &ep.port, &addr, &ep.peer)
			if e != nil || ep.index != len(eps) || ep.app < 0 || ep.app > len(paths) {
				return nil, nil, fmt.Errorf("invalid WFP endpoint: %s", line)
			}
			ep.addr, e = netip.ParseAddr(addr)
			if e != nil {
				return nil, nil, e
			}
			eps = append(eps, ep)
		}
	}
}
func (l *wfpLease) retire(indices []int) error {
	var b strings.Builder
	fmt.Fprintf(&b, "X%d\n", len(indices))
	for _, v := range indices {
		fmt.Fprintln(&b, v)
	}
	if _, e := io.WriteString(l.input, b.String()); e != nil {
		return e
	}
	select {
	case line := <-l.replies:
		if _, e := fmt.Sscanf(line, "ACTIVE %d", &l.active); e != nil {
			return fmt.Errorf("WFP retirement: %s", line)
		}
		return nil
	case <-time.After(4 * time.Second):
		return fmt.Errorf("WFP retirement timeout")
	}
}
func (r retirement) close(ctx context.Context, l *wfpLease) error {
	if err := l.retire(r.indices); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for _, id := range r.ids {
		if id == "" {
			return fmt.Errorf("missing session ID")
		}
		if _, err := coreCall(ctx, id); err != nil {
			return err
		}
	}
	if len(r.ids) > 0 {
		closed := map[string]bool{}
		for _, id := range r.ids {
			closed[id] = true
		}
		for {
			remaining, err := coreCall(ctx, "")
			if err != nil {
				return err
			}
			found := false
			for _, f := range remaining {
				if closed[f.ID] {
					found = true
					break
				}
			}
			if !found {
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("old core session still present: %w", ctx.Err())
			case <-time.After(30 * time.Millisecond):
			}
		}
	}
	fmt.Fprintf(os.Stderr, "retired flows=%d sessions=%d active=%d\n", len(r.indices), len(r.ids), l.active)
	return nil
}
