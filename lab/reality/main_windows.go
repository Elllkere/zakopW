// Guest-only end-to-end Reality test. No raw URLs, addresses, subscription
// contents, core logs or response bodies may reach the serial console.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"zakopw/internal/profiles"
)

const tun = "172.31.254.1"
const direct = "10.0.2.15"
const db = "reality.db"

var roots *x509.CertPool

func main() {
	if os.Getenv("COMPUTERNAME") != "ZAKOPW-LAB" {
		os.Exit(1)
	}
	if _, err := os.Stat("C:\\Lab\\guest.marker"); err != nil {
		os.Exit(1)
	}
	pem, err := os.ReadFile("roots.pem")
	roots = x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		fmt.Println("FAIL roots")
		os.Exit(1)
	}
	if len(os.Args) == 3 && os.Args[1] == "probe" {
		b, _ := json.Marshal(probe(os.Args[2]))
		os.Stdout.Write(b)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "hold" {
		// In the fault lab the parent compares exit addresses in guest RAM.
		// Never log the JSON responses from this anonymous pipe.
		held := oneDirectSocket(observation{IP: "1.1.1.1"})
		defer held.CloseIdleConnections()
		scan := bufio.NewScanner(os.Stdin)
		enc := json.NewEncoder(os.Stdout)
		for scan.Scan() && scan.Text() == "check" {
			if enc.Encode(httpsProbe(held, "1.1.1.1")) != nil {
				return
			}
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "import" {
		if !prepare(os.Args[2]) {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || !exercise(os.Args[1]) {
		os.Exit(1)
	}
}
func transport() *http.Transport {
	return &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
}
func client(t *http.Transport, limit time.Duration) *http.Client {
	return &http.Client{Transport: t, Timeout: limit, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func prepare(file string) bool {
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	var url, link, hy2 string
	scan := bufio.NewScanner(io.LimitReader(f, 65536))
	for scan.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scan.Text(), "\ufeff"))
		if strings.HasPrefix(line, "https://") && url == "" {
			url = line
		}
		if strings.HasPrefix(line, "vless://") && link == "" {
			link = line
		}
		if (strings.HasPrefix(line, "hy2://") || strings.HasPrefix(line, "hysteria2://")) && hy2 == "" {
			hy2 = line
		}
	}
	if scan.Err() != nil {
		return false
	}
	if _, err := os.Stat("switch.test"); err == nil {
		if link == "" || hy2 == "" {
			return false
		}
		if url != "" {
			v, h, e := profiles.SubscriptionPair(context.Background(), client(transport(), 22*time.Second), url, link, hy2)
			if e == nil {
				link, hy2 = v, h
				fmt.Println("IMPORT subscription pair matched")
			} else {
				fmt.Println("SUBSCRIPTION fallback saved-pair")
			}
		}
		link += "\n" + hy2
	} else if url != "" {
		found, e := profiles.RealityLink(context.Background(), client(transport(), 22*time.Second), url, link)
		if e == nil {
			if link != "" {
				original, e1 := profiles.Parse([]byte(link))
				current, e2 := profiles.Parse([]byte(found))
				if e1 != nil || e2 != nil {
					return false
				}
				a, b := original[0], current[0]
				fmt.Printf("MATCH sniChanged=%t fpChanged=%t alpnChanged=%t\n", a.SNI != b.SNI, a.Fingerprint != b.Fingerprint, a.ALPN != b.ALPN)
				fmt.Printf("MATCH sidChanged=%t spxChanged=%t hintChanged=%t\n", a.ShortID != b.ShortID, a.SpiderX != b.SpiderX, a.SupportsX25519MLKEM768 != b.SupportsX25519MLKEM768)
			}
			link = found
			fmt.Println("IMPORT subscription matched")
		} else {
			reason := "fetch"
			if strings.Contains(e.Error(), "HTTP status") {
				reason = "status"
			}
			if errors.Is(e, profiles.ErrSubscriptionTLS) {
				reason = "certificate"
			}
			if errors.Is(e, profiles.ErrSubscriptionTimeout) {
				reason = "timeout"
			}
			if errors.Is(e, profiles.ErrRealityNotFound) {
				reason = "no-match"
			}
			if errors.Is(e, profiles.ErrNoRealityLinks) {
				reason = "no-links"
			}
			if errors.Is(e, profiles.ErrUnsupportedReality) {
				reason = "unsupported"
			}
			if errors.Is(e, profiles.ErrRealityOptions) {
				reason = "options"
			}
			if strings.Contains(e.Error(), "invalid") {
				reason = "format"
			}
			fmt.Println("SUBSCRIPTION fallback", reason)
		}
	}
	if link == "" {
		fmt.Println("FAIL missing link")
		return false
	}
	if _, err := profiles.Parse([]byte(link)); err != nil {
		fmt.Println("FAIL parse")
		return false
	}
	if profiles.Import(db, "test", []byte(link)) != nil {
		fmt.Println("FAIL catalog")
		return false
	}
	s, e := profiles.Active(db)
	if e != nil || s.Scheme != "vless" || s.PublicKey == "" {
		return false
	}
	fmt.Printf("IMPORT reality=true vision=%t spx=%t\n", s.Flow != "", s.SpiderX != "")
	return true
}

type observation struct {
	Local, Exit, IP string
	Failure         string
}

func probe(target string) observation {
	if mode, addr, ok := strings.Cut(target, "|"); ok {
		return udpProbe(mode, addr)
	}
	socket := make(chan observation, 1)
	host, ip, _ := strings.Cut(target, "=")
	tr := transport()
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		if ip != "" {
			addr = net.JoinHostPort(ip, "443")
		}
		c, e := (&net.Dialer{Timeout: 7 * time.Second}).DialContext(ctx, "tcp4", addr)
		if e == nil {
			select {
			case socket <- observation{Local: c.LocalAddr().(*net.TCPAddr).IP.String(), IP: c.RemoteAddr().(*net.TCPAddr).IP.String()}:
			default:
			}
		}
		return c, e
	}
	result := httpsProbe(tr, host)
	select {
	case address := <-socket:
		result.Local, result.IP = address.Local, address.IP
	default:
	}
	return result
}

// Only one physical TCP dial is allowed. A silently reconnected HTTP
// transport must not pass the continuity test.
func oneDirectSocket(before observation) *http.Transport {
	tr := transport()
	tr.DisableKeepAlives = false
	first := make(chan struct{}, 1)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case first <- struct{}{}:
		default:
			return nil, errors.New("second dial")
		}
		c, e := (&net.Dialer{Timeout: 7 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(before.IP, "443"))
		if e != nil {
			return nil, e
		}
		if c.LocalAddr().(*net.TCPAddr).IP.String() != direct {
			c.Close()
			return nil, errors.New("unexpected source")
		}
		return c, nil
	}
	return tr
}

func httpsProbe(tr *http.Transport, host string) observation {
	path := "/"
	if host == "1.1.1.1" || host == "www.cloudflare.com" {
		path = "/cdn-cgi/trace"
	}
	res, e := client(tr, 12*time.Second).Get("https://" + host + path)
	var result observation
	if e != nil {
		var cert *tls.CertificateVerificationError
		var dns *net.DNSError
		switch {
		case errors.As(e, &cert):
			result.Failure = "cert"
		case errors.As(e, &dns):
			result.Failure = "dns"
		case os.IsTimeout(e):
			result.Failure = "timeout"
		default:
			result.Failure = "connection"
		}
		return result
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.TLS == nil {
		return result
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 16384))
	if e != nil {
		return result
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if path != "/" {
			if !strings.HasPrefix(line, "ip=") {
				continue
			}
			line = strings.TrimPrefix(line, "ip=")
		}
		if addr, e := netip.ParseAddr(line); e == nil && addr.IsGlobalUnicast() {
			result.Exit = addr.String()
			break
		}
	}
	return result
}
func call(app, target string) observation {
	var o observation
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, filepath.Join("C:\\Lab", app+".exe"), "probe", target).Output()
	if err == nil {
		json.Unmarshal(data, &o)
	}
	return o
}
func exercise(file string) bool {
	if !prepare(file) {
		fmt.Println("FAIL import")
		return false
	}
	host := ""
	var before observation
	for _, h := range []string{"1.1.1.1", "api.ipify.org", "www.cloudflare.com"} {
		before = call("control", h)
		if before.Exit != "" && before.Local == direct {
			host = h
			break
		}
		fmt.Printf("RETRY socket=%t direct=%t reason=%s\n", before.Local != "", before.Local == direct, before.Failure)
	}
	if host == "" {
		fmt.Println("FAIL baseline")
		return false
	}
	fmt.Println("BASELINE verified")
	entries, e := profiles.List(db)
	if e != nil || len(entries) == 0 || !entries[0].Selected || entries[0].Scheme != "vless" {
		return false
	}
	if _, err := os.Stat("switch.test"); err == nil {
		if len(entries) != 2 || entries[1].Scheme != "hysteria2" {
			return false
		}
		entries = append(entries, entries[0])
	}
	var trials []datagramTrial
	if _, err := os.Stat("datagram.test"); err == nil {
		trials = []datagramTrial{startTrial("stun", "stun.cloudflare.com:3478", "stun.l.google.com:19302"), startTrial("h3", "www.cloudflare.com", "one.one.one.one", "cloudflare-quic.com")}
	}
	cmd := exec.Command("C:\\Lab\\zakopw.exe", "lab-client", "reality.json", db)
	in, e := cmd.StdinPipe()
	if e != nil {
		return false
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		return false
	}
	var diag bytes.Buffer
	cmd.Stderr = &diag
	if e = cmd.Start(); e != nil {
		return false
	}
	scanner := bufio.NewScanner(out)
	fmt.Fprintln(in, "connect")
	ready := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "OK connect connected") {
			ready = true
			break
		}
		if strings.HasPrefix(line, "ERROR ") {
			reason := "activation"
			for _, tag := range []string{"no preferred direct route", "core exited", "DNS activation", "reserved endpoint", "invalid SOCKS5", "proxy name resolution", "unsafe TUN", "no matching server", "missing source"} {
				if strings.Contains(line, tag) {
					reason = tag
					break
				}
			}
			fmt.Println("FAIL", reason)
			break
		}
	}
	passed := ready
	if ready {
		fmt.Println("CONNECTED")
		target := host + "=" + before.IP
		held := oneDirectSocket(before)
		defer held.CloseIdleConnections()
		for i, entry := range entries {
			if i > 0 {
				if profiles.Select(db, entry.ID) != nil {
					passed = false
					break
				}
				fmt.Fprintln(in, "reload")
				if !reloadReady(scanner, i+1) {
					fmt.Println("FAIL reload")
					passed = false
					break
				}
			}
			s, e := profiles.Active(db)
			if e != nil || s.ID != entry.ID || s.Scheme != entry.Scheme {
				passed = false
				break
			}
			fmt.Printf("PHASE generation=%d protocol=%s salamander=%t\n", i+1, s.Scheme, s.Obfs == "salamander")
			if len(entries) > 1 {
				ok := httpsProbe(held, host).Exit == before.Exit
				fmt.Printf("HELD direct=%t\n", ok)
				passed = passed && ok
			}
			plain := call("control", target)
			via := call("selected", target)
			plainOK := plain.Local == direct && plain.IP == before.IP && plain.Exit == before.Exit
			viaOK := via.Local == tun && via.IP == before.IP && via.Exit != ""
			fmt.Printf("PAIR direct=%t selectedTun=%t tls=%t changedExit=%t\n", plainOK, via.Local == tun, viaOK, via.Exit != "" && via.Exit != before.Exit)
			passed = passed && plainOK && viaOK && via.Exit != before.Exit
			domain := call("control", "api4.ipify.org")
			for _, t := range trials {
				passed = t.active(via.Exit) && passed
			}
			fake := strings.HasPrefix(domain.IP, "192.0.2.")
			passed = passed && fake && domain.Local == tun && domain.Exit == via.Exit
			fmt.Printf("DOMAIN fake=%t tun=%t tls=%t sameProxy=%t\n", fake, domain.Local == tun, domain.Exit != "", domain.Exit != "" && domain.Exit == via.Exit)
		}
	}
	fmt.Fprintln(in, "quit")
	in.Close()
	quit := false
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "OK quit disconnected") {
			quit = true
		}
	}
	err := cmd.Wait()
	logs := diag.String()
	if len(entries) > 1 {
		hyTCP := strings.Count(logs, "outbound/hysteria2[upstream]: outbound connection to ")
		hyUDP := strings.Count(logs, "outbound/hysteria2[upstream]: outbound packet connection")
		order := protocolOrder(logs)
		fmt.Printf("SWITCH order=%t hyTCP=%d hyUDP=%d\n", order, hyTCP, hyUDP)
		passed = passed && order && hyTCP >= 2 && hyUDP >= len(trials)
	}
	if len(trials) > 0 {
		udpIn := strings.Count(logs, "inbound/tun[capture]: inbound packet connection to ")
		udpOut := strings.Count(logs, "outbound/vless[upstream]: outbound packet connection")
		fmt.Printf("UDP CORE tun=%d vless=%d\n", udpIn, udpOut)
		passed = passed && udpIn == len(trials)*len(entries) && udpOut >= len(trials)*((len(entries)+1)/2)
	}
	entered := strings.Count(logs, "inbound/tun[capture]: inbound connection to ")
	sent := strings.Count(logs, "outbound/vless[upstream]: outbound connection to ")
	fmt.Printf("CORE tun=%d vless=%d clean=%t\n", entered, sent, quit && err == nil)
	for _, key := range []string{"certificate", "handshake", "timeout", "connection refused", "reset by peer", "unsupported", "unknown field", "no route", "invalid UUID", "not included", "failed to initialize"} {
		if strings.Contains(logs, key) {
			fmt.Println("DIAG", key)
		}
	}
	if !ready {
		return false
	}
	after := call("selected", host+"="+before.IP)
	restored := after.Local == direct && after.Exit == before.Exit
	fmt.Printf("AFTER restored=%t\n", restored)
	for _, t := range trials {
		restored = t.restored() && restored
	}
	return passed && restored && quit && err == nil && entered == 2*len(entries) && sent >= 2*((len(entries)+1)/2)
}

// WFP and DNS status messages can precede the acknowledgement.
func reloadReady(scanner *bufio.Scanner, generation int) bool {
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "ERROR ") {
			return false
		}
		if strings.HasPrefix(line, "OK ") {
			return line == fmt.Sprintf("OK reload connected %d", generation)
		}
	}
	return false
}

func protocolOrder(logs string) bool {
	for _, scheme := range []string{"vless", "hysteria2", "vless"} {
		for _, operation := range []string{"outbound connection to ", "outbound packet connection"} {
			_, rest, ok := strings.Cut(logs, "outbound/"+scheme+"[upstream]: "+operation)
			if !ok {
				return false
			}
			logs = rest
		}
	}
	return true
}
