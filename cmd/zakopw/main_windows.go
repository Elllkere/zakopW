package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"time"
	"zakopw/internal/desk"
	"zakopw/internal/dnsmanager"
	"zakopw/internal/health"
	"zakopw/internal/labweb"
	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(a []string) error {
	if len(a) == 1 && a[0] == "lab-desktop" {
		root, e := desk.Root()
		if e != nil {
			return e
		}
		return runController(desk.Rules(root), desk.DB(root), true)
	}
	if len(a) > 0 && a[0] == "profiles" {
		return profileCommand(a[1:], os.Stdin, os.Stdout)
	}
	if len(a) == 3 && a[0] == "lab-client" {
		return runClient(a[1], a[2])
	}
	if len(a) == 1 && (a[0] == "--dns-guard" || a[0] == "--dns-guard-patterns") {
		return dnsmanager.RunGuest(a[0] == "--dns-guard-patterns")
	}
	if len(a) != 2 {
		return fmt.Errorf("usage: zakopw plan|render|render-dns|domain-set|check-internet|lab-client|lab-routes|lab-dns|lab-failover|lab-online FILE.json")
	}
	if a[0] == "check-internet" {
		return checkInternet(a[1])
	}
	if a[0] == "lab-client" {
		return runClient(a[1], "")
	}
	p, err := policy.Read(a[1])
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	if a[0] == "lab-dns" || a[0] == "render-dns" || a[0] == "domain-set" {
		p, err = p.LiveDNS()
		if err != nil {
			return err
		}
	}
	out.SetIndent("", "  ")
	switch a[0] {
	case "plan":
		return out.Encode(p)
	case "render":
		return out.Encode(p.Core())
	case "domain-set":
		set, _ := p.DomainSet()
		return out.Encode(set)
	case "render-dns":
		cfg := p.SystemDNSCore()
		if secret := os.Getenv(secretEnv); secret != "" {
			cfg["experimental"] = policy.Object{"clash_api": policy.Object{"external_controller": coreAddr, "secret": secret}}
		}
		return out.Encode(cfg)
	case "lab-routes", "lab-dns", "lab-failover", "lab-online":
		if a[0] != "lab-routes" && !p.WFP() {
			return fmt.Errorf("%s requires the WFP guest profile", a[0])
		}
		if p.Mode != "selective" {
			return fmt.Errorf("only selective routes supported")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		table, err := routes.Open(p.WFP())
		if err != nil {
			return err
		}
		return watch(ctx, a[1], p, table, a[0], nil)
	default:
		return fmt.Errorf("unknown command %q", a[0])
	}
}
func watch(ctx context.Context, path string, p policy.Plan, table routes.Table, mode string, ready func()) (err error) {
	c := &routes.Controller{Backend: table}
	interval := 25 * time.Second
	var exited <-chan struct{}
	var changed <-chan struct{}
	var cleanup error
	var wfp *wfpLease
	var dns *dnsLease
	if p.WFP() {
		var stop func() error
		changed, stop, err = table.Monitor()
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, stop()) }()
		if err = table.Check(table.Managed(p.Routes), nil); err != nil {
			return err
		}
		l, e := startWFP(ctx, p)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, l.close(cleanup == nil)) }()
		exited = l.done
		wfp = l
		interval = 5 * time.Second
	}
	defer func() { cleanup = c.Close(); err = errors.Join(err, cleanup) }()
	var ticks <-chan time.Time
	var checker *health.Checker
	var pending <-chan linkResults
	var round int
	var standby *labStandby
	if mode == "lab-failover" || mode == "lab-online" {
		period := 800 * time.Millisecond
		if mode == "lab-online" {
			check, e := labweb.Checker(1500 * time.Millisecond)
			if e != nil {
				return e
			}
			checker = &check
			period = 3500 * time.Millisecond
		}
		standby, err = openStandby()
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, standby.close()) }()
		tick := time.NewTicker(period)
		defer tick.Stop()
		ticks = tick.C
	}
	if err = c.Sync(table.Managed(p.Routes)); err != nil {
		return err
	}
	var dnsExited <-chan struct{}
	if mode == "lab-dns" {
		_, marker := p.DomainSet()
		if e := waitSet(ctx, marker, p.FakeRange4(), "127.0.0.1:53"); e != nil {
			return e
		}
		var e error
		dns, e = startDNS(ctx, p)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, dns.close()) }()
		dnsExited = dns.done
	}
	if ready != nil {
		ready()
	} else {
		fmt.Println("active routes:", len(p.Routes), "Ctrl+C to clean up")
	}
	reload := time.NewTicker(250 * time.Millisecond)
	defer reload.Stop()
	renew := time.NewTicker(interval)
	var nextLookup time.Time
	defer renew.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-exited:
			return fmt.Errorf("WFP helper exited unexpectedly")
		case <-dnsExited:
			return fmt.Errorf("DNS manager exited unexpectedly")
		case <-ticks:
			if pending == nil {
				round++
				pending = pollLinks(ctx, checker, round)
			}
		case results := <-pending:
			pending = nil
			if err = standby.apply(results); err != nil {
				return err
			}
		case <-changed:
			if err = c.Sync(table.Managed(p.Routes)); err != nil {
				return fmt.Errorf("network changed: %w", err)
			}
		case <-renew.C:
			if err = c.Sync(table.Managed(p.Routes)); err != nil {
				return err
			}
			if err = c.Renew(); err != nil {
				return err
			}
		case <-reload.C:
			if wfp != nil && wfp.active > 0 {
				if e := wfp.retire(nil); e != nil {
					return e
				}
				if wfp.active == 0 {
					fmt.Fprintln(os.Stderr, "retirement clean")
				}
			}
			// Ordered actions are compiled into the running core. Only a
			// controller Reload may replace them and the capture union together.
			if p.Rules != nil {
				if len(p.ProcessNames) == 0 {
					continue
				}
				next := p
				if time.Now().After(nextLookup) {
					nextLookup = time.Now().Add(5 * time.Second)
					next = preloadApps(p, "", installedPaths)
				}
				next, e := discoverApps(next)
				if e != nil {
					return e
				}
				if !slices.Equal(next.Processes, p.Processes) {
					if e = validateApps(next); e != nil {
						return e
					}
					if e = wfp.update(next); e != nil {
						return e
					}
					p = next
					rememberApps(p, appCachePath())
				}
				continue
			}
			next, e := policy.ReadFor(path, p.Server, p.Proxy)
			if e != nil {
				fmt.Fprintln(os.Stderr, "keeping previous policy:", e)
				continue
			}
			if next.Rules != nil {
				continue
			}
			if dns != nil {
				next, e = next.LiveDNS()
				if e != nil {
					fmt.Fprintln(os.Stderr, "keeping previous policy:", e)
					continue
				}
			}
			domains := !slices.Equal(p.Domains, next.Domains)
			if p.WFP() != next.WFP() || next.FakeRange4() != p.FakeRange4() || next.Mode != p.Mode || next.Server != p.Server || next.Resolver != p.Resolver || (domains && dns == nil) {
				fmt.Fprintln(os.Stderr, "incompatible profile, keeping previous policy")
				continue
			}
			if !domains && slices.Equal(next.Routes, p.Routes) && slices.Equal(next.Apps(), p.Apps()) {
				continue
			}
			start := time.Now()
			rejected, fatal := applyRules(ctx, p, next, c, table, wfp, dns)
			if fatal != nil {
				return fatal
			}
			if rejected != nil {
				fmt.Fprintln(os.Stderr, "keeping previous policy:", rejected)
				continue
			}
			p = next
			fmt.Printf("UPDATED apps=%d domains=%d routes=%d elapsed=%v\n", len(p.Apps()), len(p.Domains), len(p.Routes), time.Since(start))
		}
	}
}
