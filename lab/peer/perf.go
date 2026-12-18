package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

var perfTLS *tls.Config
var block = make([]byte, 64<<10)

func initPerf(path string) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		panic(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"bench.perf.test"}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		panic(e)
	}
	if e = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		panic(e)
	}
	perfTLS = &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}
func perfUDP(b []byte) []byte {
	if len(b) == 96 && string(b[:4]) == "PERF" {
		return b
	}
	return nil
}
func servePerf(c net.Conn, path, ip string) {
	t := tls.Server(c, perfTLS)
	defer t.Close()
	req, e := http.ReadRequest(bufio.NewReader(t))
	if e != nil {
		return
	}
	id := strings.TrimPrefix(req.URL.Path, "/")
	if len(id) > 60 || req.Method != "GET" || req.Host != "bench.perf.test" {
		return
	}
	size := 1024
	if strings.HasSuffix(id, "-bulk") {
		size = 4 << 20
	}
	fmt.Fprintf(t, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", size)
	for size > 0 {
		n := min(size, len(block))
		if _, e = t.Write(block[:n]); e != nil {
			return
		}
		size -= n
	}
	log.Printf("HTTPS %s %s %s %s", id, path, c.RemoteAddr(), ip)
}
