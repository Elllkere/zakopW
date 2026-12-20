package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestRecordedSwitch(t *testing.T) {
	required := []string{"IMPORT subscription pair matched", "BASELINE verified", "BASELINE stun verified", "BASELINE h3 verified", "CONNECTED"}
	for _, phase := range []string{"1 protocol=vless salamander=false", "2 protocol=hysteria2 salamander=true", "3 protocol=vless salamander=false"} {
		required = append(required, "PHASE generation="+phase, "HELD direct=true",
			"PAIR direct=true selectedTun=true tls=true changedExit=true",
			"UDP stun direct=true selectedTun=true reply=true sameTarget=true proxyExit=true",
			"UDP h3 direct=true selectedTun=true reply=true sameTarget=true proxyExit=true",
			"DOMAIN fake=true tun=true tls=true sameProxy=true")
	}
	required = append(required, "SWITCH order=true hyTCP=2 hyUDP=2", "UDP CORE tun=6 vless=8", "CORE tun=6 vless=8 clean=true", "AFTER restored=true", "AFTER stun restored=true", "AFTER h3 restored=true")
	s := recorded(t, "run54", required...)
	if strings.Count(s, "PHASE generation=") != 3 || strings.Contains(s, "SUBSCRIPTION fallback") {
		t.Fatal("unexpected protocol run")
	}
}

func TestReloadConfirmation(t *testing.T) {
	for _, tc := range []struct {
		lines string
		ok    bool
	}{
		{"READY dual ALE_APP_ID TCP_CONNECT UDP_BIND TUN_SOURCE_GUARD\nNRPT READY 1\nOK reload connected 2\n", true},
		{"OK reload connected 1\n", false},
		{"OK reload connected 20\n", false},
		{"ERROR reload disconnected 1\nOK reload connected 2\n", false},
		{"NRPT READY 1\n", false},
	} {
		if reloadReady(bufio.NewScanner(strings.NewReader(tc.lines)), 2) != tc.ok {
			t.Fatal("incorrect reload result")
		}
	}
}

func TestProtocolOrder(t *testing.T) {
	v, h := "vless", "hysteria2"
	if !protocolOrder([]string{v, h, v}) || protocolOrder([]string{v, h}) || protocolOrder([]string{h, v, v}) || protocolOrder([]string{v, v, v}) {
		t.Fatal("missing or reordered protocol")
	}
}
func TestConfirmedSession(t *testing.T) {
	for _, s := range []struct {
		data string
		ok   bool
	}{{"TOTAL 10 5 1\nOK lab-stats connected 1", true}, {"OK lab-stats connected 1", false}, {"TOTAL 0 1 1\nOK lab-stats connected 2", false}, {"TOTAL 2 3 0\nERROR unavailable", false}} {
		var in strings.Builder
		if confirmedSession(&in, bufio.NewScanner(strings.NewReader(s.data))) != s.ok || in.String() != "lab-stats\n" {
			t.Fatal(s.data)
		}
	}
}
