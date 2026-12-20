//go:build desktop && production && xraydesktop && xraylab && xrayrules

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/profiles"
)

type peerMap = map[string]any

// Generate a short-lived certificate for the VM peer only. The Windows
// certificate store and the original read-only test medium are untouched.
func peerTLS(t *testing.T) (peerMap, []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("key")
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("certificate")
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal("private key")
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	priv := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})
	return peerMap{"certificate": strings.Split(string(pub), "\n"), "key": strings.Split(string(priv), "\n")}, pub
}

func peerInbounds(token string, cert peerMap) []peerMap {
	const addr = "10.0.2.15"
	return []peerMap{
		{"listen": addr, "port": 21441, "protocol": "socks", "settings": peerMap{"auth": "password", "accounts": []peerMap{{"user": "trial", "pass": token}}, "ip": addr, "udp": true}},
		{"listen": addr, "port": 21442, "protocol": "shadowsocks", "settings": peerMap{"method": "aes-256-gcm", "password": token, "network": "tcp,udp"}},
		{"listen": addr, "port": 21443, "protocol": "trojan", "settings": peerMap{"users": []peerMap{{"password": token}}}, "streamSettings": peerMap{"network": "tcp", "security": "tls", "tlsSettings": peerMap{"certificates": []peerMap{cert}}}},
		{"listen": addr, "port": 21444, "protocol": "hysteria", "settings": peerMap{"version": 2, "users": []peerMap{{"auth": token}}}, "streamSettings": peerMap{"network": "hysteria", "security": "tls", "tlsSettings": peerMap{"alpn": []string{"h3"}, "certificates": []peerMap{cert}}, "hysteriaSettings": peerMap{"version": 2}, "finalmask": peerMap{"udp": []peerMap{{"type": "salamander", "settings": peerMap{"password": token}}}}}},
	}
}

// Only the guest bootstrap process runs this test. The separate server
// fixture uses the lab's VLESS exit so the control path stays distinguishable.
func TestGuestProtocolPeers(t *testing.T) {
	dir, _ := os.Getwd()
	if !desk.Guest() || !guestServiceTest() || !strings.EqualFold(dir, "C:\\Lab") {
		t.Skip("VM only")
	}
	for _, name := range []string{"guest.marker", "protocols.test"} {
		if _, err := os.Stat(name); err != nil {
			t.Skip("missing VM marker")
		}
	}
	g := &Guest{}
	g.sources(t)
	v, err := profiles.ParseTrialVLESS(g.link)
	if err != nil || v.Network != "tcp" || v.PublicKey == "" || len(v.Mask) != 0 {
		t.Fatal("fixture upstream")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	ep, err := v.Endpoint(ctx)
	if err != nil {
		t.Fatal("fixture endpoint")
	}
	nic, err := net.InterfaceByName(os.Getenv("ZAKOPW_PEER_INTERFACE"))
	if err != nil || !strings.EqualFold(nic.HardwareAddr.String(), "52:54:00:77:00:10") {
		t.Fatal("adapter")
	}
	out := v.XrayOutbound(ep)
	out["streamSettings"].(peerMap)["sockopt"] = peerMap{"interface": nic.Name}
	token := rand.Text()
	cert, public := peerTLS(t)
	b, err := json.Marshal(peerMap{"log": peerMap{"loglevel": "none"}, "inbounds": peerInbounds(token, cert), "outbounds": []peerMap{out}})
	if err != nil {
		t.Fatal("fixture config")
	}
	defer clear(b)
	roots, err := os.ReadFile("roots.pem")
	if err != nil {
		t.Fatal("roots")
	}
	defer func() {
		if os.WriteFile("roots.pem", roots, 0600) != nil {
			t.Error("restore roots")
		}
	}()
	if os.WriteFile("roots.pem", append(append(roots, '\n'), public...), 0600) != nil {
		t.Fatal("test trust")
	}
	cmd := exec.CommandContext(ctx, "C:\\Lab\\bin\\xray.exe", "run", "-config", "stdin:", "-format", "json")
	cmd.Stdin = bytes.NewReader(b)
	if cmd.Start() != nil {
		t.Fatal("peer launch")
	}
	defer func() { cancel(); cmd.Wait() }()
	if os.WriteFile("peer.token", []byte(token), 0600) != nil {
		t.Fatal("token")
	}
	defer os.Remove("peer.token")
	if os.WriteFile("peer.pid", []byte(strconv.Itoa(cmd.Process.Pid)), 0600) != nil {
		t.Fatal("pid")
	}
	defer os.Remove("peer.pid")
	for ctx.Err() == nil {
		if _, err := os.Stat("peers.stop"); err == nil {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatal("peer timeout")
}
