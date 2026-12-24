package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"time"
	"zakopw/internal/layout"

	"golang.org/x/sys/windows"

	"zakopw/internal/desk"
	"zakopw/internal/dnsmanager"
	"zakopw/internal/driver"
	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

func runController(path, catalog string, desktop bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return controller(ctx, path, catalog, desktop, nil, "")
}
func controller(ctx context.Context, path, catalog string, desktop bool, service *desk.Service, product string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	// The lifetime handle is not inherited by the DNS/WFP guards.
	if catalog != "" {
		catalog, err = filepath.Abs(catalog)
		if err != nil {
			return err
		}
	}
	key, _ := windows.UTF16PtrFromString("Global\\ZakopW-Lab-Client")
	mutex, err := windows.CreateMutex(nil, false, key)
	if mutex != 0 {
		defer windows.CloseHandle(mutex)
	}
	if err != nil {
		return fmt.Errorf("another client is active or inaccessible: %w", err)
	}
	if err = waitPreviousSession(); err != nil {
		return fmt.Errorf("startup recovery: %w", err)
	}
	// Only after the old WFP helpers have released their handles can a
	// restarted MSI controller unload a driver left by a crashed session.
	if product != "" {
		if layout.Portable {
			// Reconcile only an abandoned package carrying this product's marker.
			if err = driver.SessionPackage(product, false); err != nil {
				return err
			}
		} else if err = driver.StopOwned(product); err != nil {
			return err
		}
	}
	runtimeDir := layout.Runtime()
	if err = os.MkdirAll(runtimeDir, 0700); err != nil {
		return err
	}
	if err = os.Chdir(runtimeDir); err != nil {
		return err
	}
	run := func(input io.Reader, out io.Writer) error {
		return clientLoop(ctx, input, out, func() (policy.Plan, error) {
			var p policy.Plan
			var err error
			if service != nil {
				p, err = servicePlan(ctx, service.Take())
				if err != nil && desk.FailureToken(err) == "" {
					err = errors.Join(desk.ErrProfile, err)
				}
			} else if desktop {
				dns := routes.Uplink().Resolver
				if !dns.IsValid() {
					return p, fmt.Errorf("no active DNS server")
				}
				p, err = profilePlan(ctx, abs, catalog, dns)
			} else {
				p, err = labProfile(ctx, abs, catalog)
			}
			if err != nil {
				return p, err
			}
			// The interactive voice lab needs the same Global path with
			// local-only counters. Keep the CLI gate closed on ordinary hosts.
			if p.Mode == "global" && (service != nil || desktop || (desk.Guest() && os.Getenv("ZAKOPW_LAB_STATS") == "1" && p.Proxy != nil)) {
				p.IPv4OnlyUplink = routes.Uplink().IPv4Only
				return p, nil
			}
			if layout.Portable {
				// Reload validates the new plan while the old session may still be using WFP.
				// Installation is deferred until the previous session has released its lease.
				if product == "" {
					return p, driver.Unverified
				}
			} else if product != "" {
				err = driver.ValidateOwned(product)
			} else {
				err = driver.Check()
			}
			if err != nil {
				return p, err
			}
			if p.Mode != "selective" || !p.WFP() {
				return p, fmt.Errorf("require selective WFP profile")
			}
			p = preloadApps(p, cacheFor(ctx), lookupFor(ctx))
			if p, err = discoverApps(p); err != nil {
				return p, errors.Join(desk.ErrApps, err)
			}
			if err = validateApps(p); err != nil {
				return p, errors.Join(desk.ErrApps, err)
			}
			rememberApps(p, cacheFor(ctx))
			return p.LiveDNS()
		}, func(ctx context.Context, p policy.Plan, ready func()) (err error) {
			if product != "" && p.WFP() {
				if layout.Portable {
					if err = driver.SessionPackage(product, true); err != nil {
						return errors.Join(desk.ErrDriverStart, err)
					}
					defer func() { err = errors.Join(err, driver.SessionPackage(product, false)) }()
				}
				if err = driver.StartOwned(product); err != nil {
					return errors.Join(desk.ErrDriverStart, err)
				}
				// runSession returns after all DNS, route, WFP and TUN cleanup.
				defer func() { err = errors.Join(err, driver.StopOwned(product)) }()
			}
			return runSession(ctx, abs, p, ready)
		})
	}
	if service != nil {
		return service.Serve(ctx, run)
	}
	if desktop {
		return desk.Serve(ctx, run)
	}
	return run(os.Stdin, os.Stdout)
}

// The old controller can be gone before its WFP and DNS guards exit.
// Check the lifetime handles without taking ownership or forcing cleanup.
func waitPreviousSession() error {
	name, err := windows.UTF16PtrFromString("Global\\ZakopW-Lab-WFP")
	if err != nil {
		return err
	}
	until := time.Now().Add((routes.ProcessLease + 6) * time.Second)
	for {
		h, e := windows.CreateMutex(nil, false, name)
		if h != 0 {
			windows.CloseHandle(h)
		}
		if e == nil {
			e = dnsmanager.RecoverGuest()
		}
		if !errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
			return e
		}
		if time.Now().After(until) {
			return fmt.Errorf("previous session cleanup timeout: %w", e)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func runSession(parent context.Context, path string, p policy.Plan, ready func()) (err error) {
	if err = dnsmanager.RecoverGuest(); err != nil {
		return errors.Join(desk.ErrRecovery, err)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	c, err := startCore(ctx, p)
	if err != nil {
		return errors.Join(desk.ErrCore, err)
	}
	defer func() {
		// watch has released NRPT, routes and WFP before stopping the core.
		err = errors.Join(err, c.stop(), dnsmanager.RecoverGuest())
		deadline := time.Now().Add(6 * time.Second)
		for {
			if _, e := routes.Open(true); e != nil {
				break
			}
			if time.Now().After(deadline) {
				err = errors.Join(err, fmt.Errorf("TUN still present"))
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	go func() {
		select {
		case <-c.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	t, err := c.table(ctx, p)
	if err != nil {
		return errors.Join(desk.ErrTun, err)
	}
	if p.Mode == "global" {
		if err = awaitGlobalDNS(ctx); err != nil {
			return errors.Join(desk.ErrGlobalDNS, err)
		}
		ready()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				if e := t.CheckGlobal(); e != nil {
					return e
				}
			}
		}
	}
	return watch(ctx, path, p, t, "lab-dns", ready)
}

type sessionRunner func(context.Context, policy.Plan, func()) error

// Guest-only correlation with the owning process. Only local ports
// and byte counters pass through this private pipe.
func labCounters(out io.Writer, flows []coreFlow) {
	for _, f := range flows {
		m := f.Metadata
		if m.Type != "tun/capture" || (m.Network != "udp" && m.Network != "tcp") || !slices.Contains(f.Chains, "upstream") {
			continue
		}
		src, err := strconv.ParseUint(m.SourcePort, 10, 16)
		dst, e := strconv.ParseUint(m.DestinationPort, 10, 16)
		if err != nil || e != nil || src == 0 || dst == 0 {
			continue
		}
		class := "other"
		switch {
		case dst == 443:
			class = "https"
		case dst >= 50000 && dst <= 65535:
			class = "high"
		case dst == 19302 || dst == 19304 || dst == 3478:
			class = "stun"
		}
		// Different UDP peers can share both the local port and class.
		// Only the trial's numeric sequence is safe to expose here.
		suffix := ""
		if f.serial != 0 {
			suffix = " " + strconv.FormatUint(f.serial, 10)
		}
		fmt.Fprintf(out, "FLOW %s %d %s %d %d%s\n", m.Network, src, class, f.Upload, f.Download, suffix)
	}
}

// Commands are serialized. A positive acknowledgement follows activation
// or completed teardown, never just a request to start a background task.
func clientLoop(ctx context.Context, input io.Reader, out io.Writer, read func() (policy.Plan, error), run sessionRunner) error {
	commands := make(chan string)
	stop := make(chan struct{})
	defer close(stop)
	var scanErr error
	go func() {
		defer close(commands)
		s := bufio.NewScanner(input)
		for s.Scan() {
			select {
			case commands <- strings.ToLower(strings.TrimSpace(s.Text())):
			case <-stop:
				return
			}
		}
		scanErr = s.Err()
	}()
	var done chan error
	var cancel context.CancelFunc
	var current context.Context
	var generation int
	var meter trafficMeter

	reply := func(action string, err error) {
		state := "disconnected"
		if done != nil {
			state = "connected"
		}
		if err != nil {
			detail := desk.FailureToken(err)
			if detail == "" {
				detail = strings.Join(strings.Fields(err.Error()), " ")
			}
			fmt.Fprintf(out, "ERROR %s %s %d %s\n", action, state, generation, detail)
			return
		}
		fmt.Fprintf(out, "OK %s %s %d\n", action, state, generation)
	}
	disconnect := func() error {
		if done == nil {
			return nil
		}
		cancel()
		err := <-done
		done = nil
		return err
	}
	connect := func(p policy.Plan) error {
		active, abort := context.WithCancel(withTrafficSession(ctx))
		current = active
		cancel = abort
		ready := make(chan struct{})
		result := make(chan error, 1)
		done = result
		go func() { result <- run(active, p, func() { close(ready) }) }()
		select {
		case <-ready:
			generation++
			meter = trafficMeter{}
			return nil
		case err := <-result:
			abort()
			done = nil
			return errors.Join(fmt.Errorf("activation stopped"), err)
		case <-ctx.Done():
			return errors.Join(ctx.Err(), disconnect())
		}
	}
	reply("ready", nil)
	for {
		select {
		case <-ctx.Done():
			return disconnect()
		case err := <-done:
			cancel()
			done = nil
			reply("session", errors.Join(fmt.Errorf("session stopped"), err))
		case cmd, ok := <-commands:
			if !ok {
				return errors.Join(scanErr, disconnect())
			}
			var err error
			switch cmd {
			case "traffic":
				if done == nil {
					break
				}
				poll, stopPoll := context.WithTimeout(current, 900*time.Millisecond)
				details := os.Getenv("ZAKOPW_LAB_STATS") == "1"
				snapshot, e := trafficSnapshot(poll, details)
				stopPoll()
				if e != nil {
					err = e
					break
				}
				speed := meter.sample(snapshot, time.Now())
				// Opt-in guest diagnostics stay on the controller's local
				// stream. The desktop receives only the aggregate rates.
				if details {
					var sample strings.Builder
					sample.WriteString("BEGIN FLOW\n")
					labCounters(&sample, snapshot.Connections)
					sample.WriteString("END FLOW\n")
					fmt.Fprint(os.Stderr, sample.String())
				}
				fmt.Fprintf(out, "OK traffic connected %d %d %d\n", generation, speed.down, speed.up)
				continue
			case "lab-stats":
				if done == nil || os.Getenv("ZAKOPW_LAB_STATS") != "1" {
					err = errors.New("lab statistics disabled")
					break
				}
				poll, stopPoll := context.WithTimeout(current, 2*time.Second)
				var snapshot *coreStats
				snapshot, err = trafficSnapshot(poll, true)
				stopPoll()
				if err == nil {
					fmt.Fprintf(out, "TOTAL %d %d %d\n", snapshot.DownloadTotal, snapshot.UploadTotal, len(snapshot.Connections))
					labCounters(out, snapshot.Connections)
				}
			case "status":
			case "disconnect":
				err = disconnect()
			case "quit":
				err = disconnect()
				reply(cmd, err)
				return err
			case "connect", "reload":
				if cmd == "connect" && done != nil {
					break
				}
				if cmd == "reload" && done == nil {
					err = fmt.Errorf("no active session")
					break
				}
				var p policy.Plan
				p, err = read()
				if err == nil {
					err = disconnect()
				}
				if err == nil {
					err = connect(p)
				}
			default:
				cmd = "command"
				err = fmt.Errorf("expected connect, disconnect, reload, status or quit")
			}
			reply(cmd, err)
		}
	}
}
