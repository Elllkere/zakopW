package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestFaultRun(t *testing.T) {
	testFaultRun(t, "run56")
	testFaultRun(t, "run59")
}

func TestFastRestart(t *testing.T) {
	recordedIn(t, "2026-12-18-faults", "run58",
		"IMPORT subscription pair matched",
		"HELD baseline direct=True",
		"PROXY vless tcp=True h3=True domain=True",
		"FAST start guardRunning=True",
		"FAST connected guardRunning=False",
		"HELD quick direct=True",
		"CONTROL quick tcp=True h3=True",
		"PROXY quick tcp=True h3=True domain=True",
		"PROXY later tcp=True h3=True domain=True",
		"HELD later direct=True",
		"CLEAN after processes=0 dns=True routes=True tun=True baseline=True tcp=True h3=True domain=True",
		"PASS FAULTS")
}

func testFaultRun(t *testing.T, run string) {
	t.Helper()
	clean := func(stage string) string {
		return "CLEAN " + stage + " processes=0 dns=True routes=True tun=True baseline=True tcp=True h3=True domain=True"
	}
	proxy := func(stage string) string { return "PROXY " + stage + " tcp=True h3=True domain=True" }
	held := func(stage string) string { return "HELD " + stage + " direct=True" }
	control := func(stage string) string { return "CONTROL " + stage + " tcp=True h3=True" }
	checks := []string{"IMPORT subscription pair matched", held("baseline"), clean("before"), proxy("vless")}
	block := func(proto string) {
		checks = append(checks, "BLOCK "+proto+" start", control("blocked-"+proto), held("blocked-"+proto),
			"BLOCK "+proto+" tcpStopped=True h3Stopped=True domainStopped=True coreSame=True status=connected",
			"BLOCK "+proto+" removed",
			"RESUME "+proto+" auto=True coreSame=True", held("resume-"+proto))
	}
	block("vless")
	checks = append(checks, "CRASH core start", "CRASH core disconnected", held("core"), clean("core"), proxy("reconnect"), control("reconnect"), "CRASH client start", "CRASH client coreGone=True guard=True", held("client"), control("client"), "GUARD direct=True reply=True", clean("client"), held("cleaned"), proxy("restart"), proxy("hysteria2"))
	block("hysteria2")
	checks = append(checks, clean("after"), held("after"), "PASS FAULTS")
	report := recordedIn(t, "2026-12-18-faults", run, checks...)
	for _, protocol := range []string{"vless", "hysteria2"} {
		var tcp, h3, domain int
		_, capture, ok := strings.Cut(report, "CAPTURE "+protocol+" ")
		sample, _, _ := strings.Cut(capture, "\n")
		_, err := fmt.Sscanf(sample, "tcp=%d h3=%d domain=%d", &tcp, &h3, &domain)
		if !ok || err != nil || tcp < 1 || h3 < 1 || domain < 1 || !strings.Contains(sample, "fake=True tcpReply=False domainReply=False") {
			t.Fatal("missing captured attempts", protocol)
		}
		if !strings.Contains(report, proxy("resume-"+protocol)) && !strings.Contains(report, proxy("retry-"+protocol)) {
			t.Fatal("missing recovery", protocol)
		}
	}
}
