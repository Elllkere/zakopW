package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func clientPlan(ctx context.Context, rules, catalog string) (policy.Plan, error) {
	return profilePlan(ctx, rules, catalog, netip.Addr{})
}
func profilePlan(ctx context.Context, rules, catalog string, resolver netip.Addr) (policy.Plan, error) {
	if catalog == "" {
		return policy.Read(rules)
	}
	cfg, err := desk.ReadRouting(rules)
	if err != nil {
		return policy.Plan{}, err
	}
	if cfg.AdvancedMode && len(policy.ConnectionIDs(cfg.Rules)) > 0 {
		if err := cfg.UpgradeDomains(); err != nil {
			return policy.Plan{}, err
		}
		a, err := desk.CatalogActivation(catalog, cfg.Mode, cfg.Rules, cfg.AdvancedMode)
		if err != nil {
			return policy.Plan{}, err
		}
		if !resolver.IsValid() {
			resolver = cfg.Resolver
		}
		a.LAN, a.DNS = cfg.LAN.Active(), cfg.DNS.Active()
		a.SetGlobalBypass(cfg.GlobalBypass)
		return servicePlanFor(ctx, a, resolver)
	}
	server, err := profiles.Active(catalog)
	if err != nil {
		return policy.Plan{}, err
	}
	query, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return compiledProfile(query, server, func(ep netip.AddrPort, out policy.Object) (policy.Plan, error) {
		return cfg.CompileFor(ep, out, resolver)
	})
}

// Pin every admitted endpoint and check it against the same capture rules.
// A failed DNS lookup removes that candidate for this session only.
func compiledProfile(ctx context.Context, s profiles.Server, compile func(netip.AddrPort, policy.Object) (policy.Plan, error)) (policy.Plan, error) {
	var plan policy.Plan
	var members []policy.Object
	var last error
	candidates := s.Candidates()
	resolved := make([]profiles.Server, len(candidates))
	down := make([]netip.AddrPort, len(candidates))
	slots := make(chan struct{}, 8)
	pinned := make([]netip.AddrPort, len(candidates))
	errs := make([]error, len(candidates))
	var wg sync.WaitGroup
	for i, m := range candidates {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			resolved[i], pinned[i], down[i], errs[i] = m.Pin(ctx)
		})
	}
	wg.Wait()
	var endpoints []netip.AddrPort
	for i, m := range resolved {
		ep := pinned[i]
		if errs[i] != nil {
			last = errors.Join(desk.ErrEndpoint, errs[i])
			continue
		}
		out := m.DesktopOutbound(ep)
		if out == nil {
			return policy.Plan{}, errors.New("invalid upstream")
		}
		p, e := compile(ep, out)
		if e != nil {
			return policy.Plan{}, e
		}
		if down[i].IsValid() {
			if _, e = compile(down[i], out); e != nil {
				return policy.Plan{}, e
			}
		}
		if len(members) == 0 {
			plan = p
		}
		if down[i].IsValid() {
			plan.Downloads = append(plan.Downloads, down[i])
		}
		members = append(members, out)
		endpoints = append(endpoints, ep)
	}
	if len(members) == 0 {
		if last == nil {
			last = errors.New("no upstream")
		}
		return policy.Plan{}, last
	}
	if b := s.Pool; b != nil {
		settings := policy.Object{"expected": b.Expected, "tolerance": b.Tolerance}
		if b.MaxRTT != "" {
			settings["maxRTT"] = b.MaxRTT
		}
		if len(b.Baselines) > 0 {
			settings["baselines"] = b.Baselines
		}
		plan.Balance = &policy.Balance{Endpoints: endpoints, Members: members, Settings: settings, Ping: b.Ping.Settings()}
	}
	return plan, nil
}

// Sensitive inputs come from stdin, never process arguments.
func profileCommand(args []string, in io.Reader, out io.Writer) error {
	usage := errors.New("usage: zakopw profiles FILE.db list | import NAME | subscribe NAME | refresh NAME | remove NAME | select ID|none")
	if len(args) == 2 && args[1] == "list" {
		entries, err := profiles.List(args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(entries)
	}
	if len(args) != 3 {
		return usage
	}
	path, action, value := args[0], args[1], args[2]
	var err error
	switch action {
	case "import", "subscribe":
		limit := 4 << 20
		if action == "subscribe" {
			limit = 8192
		}
		data, e := io.ReadAll(io.LimitReader(in, int64(limit+1)))
		if e != nil || len(data) > limit {
			return errors.New("invalid or oversized input")
		}
		defer clear(data)
		if action == "import" {
			err = profiles.Import(path, value, data)
		} else {
			err = profiles.Subscribe(context.Background(), path, value, string(data))
		}
	case "refresh":
		err = profiles.Refresh(context.Background(), path, value)
	case "remove":
		err = profiles.Remove(path, value)
	case "select":
		err = profiles.Select(path, value)
	default:
		return usage
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "OK", action)
	return err
}
