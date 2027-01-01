package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"time"

	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

type trialProfileKey struct{}

func runClient(path, catalog string) error {
	if catalog != "-" || !layout.XrayLab {
		return runController(path, catalog, false)
	}
	// Read exactly one bounded frame before the line-based command protocol.
	// No share URL, mask or user ID in process arguments or on disk.
	var n uint32
	if binary.Read(os.Stdin, binary.BigEndian, &n) != nil || n < 1 || n > 65536 {
		return errors.New("invalid link frame")
	}
	b := make([]byte, n)
	defer clear(b)
	if _, err := io.ReadFull(os.Stdin, b); err != nil {
		return err
	}
	v, err := profiles.ParseTrialVLESS(string(b))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return controller(context.WithValue(ctx, trialProfileKey{}, v), path, "", false, nil, "")
}

func labProfile(ctx context.Context, rules, catalog string) (policy.Plan, error) {
	v, ok := ctx.Value(trialProfileKey{}).(profiles.TrialVLESS)
	if !ok {
		return clientPlan(ctx, rules, catalog)
	}
	query, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ep, err := v.Endpoint(query)
	if err != nil {
		return policy.Plan{}, err
	}
	return policy.ReadFor(rules, ep, v.XrayOutbound(ep))
}

func coreConfig(p policy.Plan) (policy.Object, []string, error) {
	if p.FakeRange4() != policy.Fake4 {
		return nil, nil, errors.New("reserved FakeIP range")
	}
	port := 0
	if p.NeedsLocalDNS() {
		port = 53
	}
	cfg, err := p.XrayCore(port, trialOrdered)
	if err == nil && !layout.Pilot && layout.ControllerAllowed() && os.Getenv("ZAKOPW_LAB_TRACE") == "1" {
		cfg["log"].(policy.Object)["loglevel"] = "info"
	}
	return cfg, []string{"run", "-config", "stdin:", "-format", "json"}, err
}

// The job owns the child, routes.Open checks
// the dedicated adapter, watch verifies the live FakeDNS response before NRPT.
func coreReady(ctx context.Context, c *ownedCore) error {
	select {
	case <-c.done:
		return errors.New("Xray stopped")
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

// On a clean Windows image the first DNS lookup can take longer than the
// DNS client's retry window. Do not advertise a working Global session until
// a real query has succeeded on the TUN. Never fall back to the uplink DNS.
func awaitGlobalDNS(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 32*time.Second)
	defer cancel()
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, "172.31.254.2:53")
	}}
	for {
		probe, stop := context.WithTimeout(ctx, 3*time.Second)
		ips, err := r.LookupNetIP(probe, "ip4", "example.com.")
		stop()
		if err == nil && len(ips) > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("Global DNS probe failed")
		case <-time.After(300 * time.Millisecond):
		}
	}
}
