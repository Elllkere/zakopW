package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"zakopw/internal/policy"
)

// One guard process owns the NRPT entries. Closing this pipe, including
// unexpected exit of the controller, tells it to roll back the lease.
type dnsLease struct {
	replies chan string
	in      io.WriteCloser
	done    chan struct{}
	err     error
}

func (d *dnsLease) close() error {
	d.in.Close()
	select {
	case <-d.done:
		return d.err
	case <-time.After(7 * time.Second):
		return fmt.Errorf("DNS cleanup unconfirmed, leaving guard to finish")
	}
}

// Called after the guest checks, WFP transaction and TUN route installation.
func startDNS(ctx context.Context, p policy.Plan) (*dnsLease, error) {
	dir, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(filepath.Dir(dir), "C:\\Lab") {
		return nil, fmt.Errorf("expected guest installation")
	}
	arg := "--dns-guard"
	if names := p.DNSNamespaces(); len(names) == 1 && names[0] == "." {
		arg = "--dns-guard-patterns"
	}
	cmd := exec.Command(dir, arg)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	d := &dnsLease{in: in, done: make(chan struct{}), replies: make(chan string, 2)}
	go func() {
		scan := bufio.NewScanner(out)
		for scan.Scan() {
			d.replies <- scan.Text()
		}
		close(d.replies)
		d.err = cmd.Wait()
		close(d.done)
	}()
	if err = d.publish(ctx, p); err == nil {
		return d, nil
	}
	if cleanup := d.close(); cleanup != nil {
		return nil, fmt.Errorf("%w: %v", err, cleanup)
	}
	return nil, err
}

func (d *dnsLease) publish(ctx context.Context, p policy.Plan) error {
	names := p.DNSNamespaces()
	if names == nil {
		names = []string{}
	}
	if e := json.NewEncoder(d.in).Encode(names); e != nil {
		return e
	}
	select {
	case line := <-d.replies:
		if line == fmt.Sprintf("NRPT READY %d", len(names)) {
			fmt.Println(line)
			return nil
		}
		return fmt.Errorf("DNS activation failed: %s", line)
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(9 * time.Second):
		return fmt.Errorf("DNS activation timed out")
	}
}

// The generated rule set has a unique .invalid name per domain list. Require
// the live core to answer from the FakeIP pool before exposing the new NRPT.
func replaceSet(ctx context.Context, p policy.Plan) error {
	rules, marker := p.DomainSet()
	b, e := json.Marshal(rules)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(".", "domain-*.tmp")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(f.Name(), policy.DomainFile); e != nil {
		return e
	}
	return waitSet(ctx, marker, p.FakeRange4(), "127.0.0.1:53")
}
func waitSet(parent context.Context, marker, pool, server string) error {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server)
	}}
	prefix := netip.MustParsePrefix(pool)
	for {
		probe, stop := context.WithTimeout(ctx, 450*time.Millisecond)
		addrs, e := resolver.LookupNetIP(probe, "ip4", marker+".")
		stop()
		if e == nil && len(addrs) == 1 && prefix.Contains(addrs[0].Unmap()) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("DNS rule set not acknowledged: %w", ctx.Err())
		case <-time.After(120 * time.Millisecond):
		}
	}
}
