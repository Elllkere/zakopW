package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"zakopw/internal/desk"
	"zakopw/internal/profiles"
)

func TestTraceCountry(t *testing.T) {
	const trace = "h=www.cloudflare.com\nip=203.0.113.7\nvisit_scheme=https\ncolo=AMS\nloc=NL\n"
	for _, tc := range []struct {
		body, want string
		ok         bool
	}{
		{trace, "NL", true},
		{strings.ReplaceAll(trace, "\n", "\r\n"), "NL", true},
		{strings.Replace(trace, "loc=NL", "loc=untrusted", 1), "", true},
		{strings.Replace(trace, "203.0.113.7", "2001:db8::1", 1), "NL", true},
		{strings.Replace(trace, "https", "http", 1), "", false},
		{strings.Replace(trace, "www.cloudflare.com", "other", 1), "", false},
		{"<html>blocked</html>", "", false},
	} {
		got, ok := traceCountry([]byte(tc.body))
		if got != tc.want || ok != tc.ok {
			t.Fatal(got, ok)
		}
	}
	var buf traceBuffer
	if _, e := buf.Write(make([]byte, 8193)); e == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestConnectionChecks(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	a.ctx = cancelled
	path := desk.DB(a.root)
	if err := profiles.Import(path, "test", []byte("socks5://example:hidden@203.0.113.1:1080\nsocks5://203.0.113.2:1080")); err != nil {
		t.Fatal(err)
	}
	entries, err := a.entries()
	if err != nil || len(entries) != 2 {
		t.Fatal("missing test entries")
	}
	ids := []string{entries[1].ID, entries[0].ID}
	results, err := a.CheckConnections(ids, "tcp")
	if err != nil || len(results) != 2 {
		t.Fatal("check failed", err)
	}
	for i, r := range results {
		if r.ID != ids[i] || r.Millis != -1 || r.Country != "" {
			t.Fatal("wrong result")
		}
	}
	encoded, _ := json.Marshal(results)
	if strings.Contains(string(encoded), "hidden") || strings.Contains(string(encoded), "203.0.113") {
		t.Fatal("sensitive data in result")
	}
	selected, e := profiles.Active(path)
	if e != nil || selected.ID != entries[0].ID || a.wanted.Load() {
		t.Fatal("selection changed")
	}
	for _, invalid := range [][]string{nil, {"not-a-server"}, {"one", "two", "three", "four"}} {
		if _, err = a.CheckConnections(invalid, "tcp"); err == nil {
			t.Fatal("unexpected checks accepted")
		}
	}
	if _, err = a.CheckConnections(ids, "unexpected"); err == nil {
		t.Fatal("invalid method")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.probes.stop = cancel
	a.CancelChecks()
	if ctx.Err() == nil {
		t.Fatal("cancel failed")
	}
}
