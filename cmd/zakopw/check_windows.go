package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"zakopw/internal/health"
)

type checkPath struct {
	Source, Gateway netip.Addr
}
type internetPlan struct {
	RootsPEM string
	Paths    []checkPath
	Targets  []health.Endpoint
}

// Identify exactly one strong-host NIC from its assigned source address.
// Reject ambiguous defaults or more specific paths bypassing this gateway.
func (p checkPath) validate(targets []health.Endpoint) (ip.LUID, error) {
	if !p.Source.IsGlobalUnicast() || p.Source.Is4In6() || p.Gateway.BitLen() != p.Source.BitLen() || p.Gateway.IsUnspecified() || p.Gateway.IsMulticast() || p.Gateway.IsLoopback() {
		return 0, errors.New("invalid source or next hop")
	}
	af := ip.AddressFamily(windows.AF_INET)
	if p.Source.Is6() {
		af = windows.AF_INET6
	}
	rows, e := ip.GetIPForwardTable2(af)
	if e != nil {
		return 0, e
	}
	var id ip.LUID
	var found bool
	for _, row := range rows {
		if row.ValidLifetime == 0 || row.DestinationPrefix.Prefix().Bits() != 0 {
			continue
		}
		if _, e := row.InterfaceLUID.IPAddress(p.Source); e != nil {
			continue
		}
		if found || row.NextHop.Addr() != p.Gateway {
			return 0, errors.New("ambiguous or unexpected default gateway")
		}
		found = true
		id = row.InterfaceLUID
	}
	if !found {
		return 0, errors.New("source or default gateway absent")
	}
	link, e := id.IPInterface(af)
	if e != nil {
		return 0, e
	}
	if !link.Connected || link.WeakHostSend || link.DisableDefaultRoutes {
		return 0, errors.New("cannot isolate this path")
	}
	for _, row := range rows {
		if row.InterfaceLUID != id || row.ValidLifetime == 0 || row.NextHop.Addr() == p.Gateway {
			continue
		}
		for _, t := range targets {
			if row.DestinationPrefix.Prefix().Contains(t.IP) {
				return 0, fmt.Errorf("more specific route to %s", t.IP)
			}
		}
	}
	return id, nil
}

func (p checkPath) probe(ctx context.Context, c health.Checker, targets []health.Endpoint) (health.Result, error) {
	id, e := p.validate(targets)
	if e != nil {
		return health.Result{}, e
	}
	r, e := c.Check(ctx, p.Source, targets)
	if e != nil {
		return health.Result{}, e
	}
	after, e := p.validate(targets)
	if e != nil || after != id {
		return health.Result{}, errors.New("path changed during probe")
	}
	return r, nil
}

// Read-only diagnostic. No WFP, route changes, or system proxy settings.
func checkInternet(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg internetPlan
	if e = dec.Decode(&cfg); e != nil {
		return e
	}
	if dec.Decode(new(any)) != io.EOF || len(cfg.Paths) < 1 || len(cfg.Paths) > 16 || len(cfg.Targets) < 1 || len(cfg.Targets) > 16 {
		return errors.New("expected one plan with 1..16 paths and targets")
	}
	c, e := health.New(2500*time.Millisecond, cfg.RootsPEM)
	if e != nil {
		return e
	}
	return cfg.run(context.Background(), c)
}

func (cfg internetPlan) run(ctx context.Context, c health.Checker) error {
	type report struct {
		checkPath
		Result health.Result
		Error  string `json:",omitempty"`
	}
	results := make(chan report, len(cfg.Paths))
	for _, path := range cfg.Paths {
		go func() {
			r, e := path.probe(ctx, c, cfg.Targets)
			item := report{checkPath: path, Result: r}
			if e != nil {
				item.Error = e.Error()
			}
			results <- item
		}()
	}
	out := json.NewEncoder(os.Stdout)
	var failed int
	for range cfg.Paths {
		item := <-results
		if e := out.Encode(item); e != nil {
			return e
		}
		if item.Error != "" {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d paths not verified", failed)
	}
	return nil
}
