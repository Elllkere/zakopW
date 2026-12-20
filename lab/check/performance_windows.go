package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"
	"zakopw/internal/policy"
)

// run only via the guest preflight in main. Share the console to use CTRL_BREAK
// on the core process group. The guest script owns the selective controller.
func perfMode(mode string) error {
	p, e := policy.Read("hybrid-vm.json")
	if e != nil {
		return e
	}
	p.Resolver = netip.MustParseAddr("203.0.113.53")
	p, e = policy.Compile(p.Config)
	if e != nil {
		return e
	}
	write := func(path string, data any) error {
		b, err := json.Marshal(data)
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0600)
	}
	var config policy.Object
	switch mode {
	case "selective":
		p, e = p.LiveDNS()
		if e != nil {
			return e
		}
		if e = write("performance.json", p.Config); e != nil {
			return e
		}
		config, e = p.XrayCore(53, true)
		if e != nil {
			return e
		}
	case "global", "through":
		global, e := policy.Compile(policy.Config{Mode: "global", Server: p.Server, Resolver: p.Resolver})
		if e != nil {
			return e
		}
		config, e = global.XrayCore(53, true)
		if e != nil {
			return e
		}
		if mode == "through" {
			config["outbounds"] = append(config["outbounds"].([]policy.Object), policy.Object{"protocol": "freedom", "tag": "plain"})
			route := config["routing"].(policy.Object)
			route["rules"] = append(route["rules"].([]policy.Object), policy.Object{"type": "field", "ip": []string{"203.0.113.23/32", "2001:db8:77::23/128"}, "outboundTag": "plain"})
		}
	default:
		return fmt.Errorf("bad mode")
	}
	config["log"].(policy.Object)["loglevel"] = "info"
	if e = write("perf.json", config); e != nil {
		return e
	}
	core, e := start("bench-core.log", "bin/xray.exe", "run", "-c", "perf.json")
	if e != nil {
		return e
	}
	defer core.stop()
	if !wait(func() bool { return hasRoute("172.31.254.0/30") || !core.alive() }) || !core.alive() {
		return fmt.Errorf("TUN unavailable")
	}
	if e = os.WriteFile("ready.perf", []byte(mode), 0600); e != nil {
		return e
	}
	end := time.Now().Add(6 * time.Minute)
	for time.Now().Before(end) {
		if _, err := os.Stat("stop.perf"); err == nil {
			return nil
		}
		if !core.alive() {
			return fmt.Errorf("lost core")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("stop timeout")
}
