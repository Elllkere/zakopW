package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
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
	server, err := profiles.Active(catalog)
	if err != nil {
		return policy.Plan{}, err
	}
	query, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ep, err := server.Endpoint(query)
	if err != nil {
		return policy.Plan{}, err
	}
	outbound := server.DesktopOutbound(ep)
	if outbound == nil {
		return policy.Plan{}, errors.New("invalid upstream")
	}
	if resolver.IsValid() {
		cfg, err := desk.ReadRouting(rules)
		if err != nil {
			return policy.Plan{}, err
		}
		return cfg.CompileFor(ep, outbound, resolver)
	}
	return policy.ReadWithResolver(rules, ep, outbound, resolver)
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
