package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"zakopw/internal/profiles"
)

func TestLiveSelection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	if err := profiles.EditGroup(path, "", "Test"); err != nil {
		t.Fatal(err)
	}
	_, groups, _ := profiles.ListGroups(path)
	if err := profiles.ImportInto(path, "manual", []byte("socks5://203.0.113.1:1080\nsocks5://203.0.113.2:1080"), groups[0].ID); err != nil {
		t.Fatal(err)
	}
	entries, _ := profiles.List(path)
	previous, target := entries[0].ID, entries[1].ID
	check := func(id string) {
		t.Helper()
		server, e := profiles.Active(path)
		_, groups, e2 := profiles.ListGroups(path)
		if e != nil || e2 != nil || server.ID != id || groups[0].Last != id {
			t.Fatal("inconsistent selection")
		}
	}
	for _, state := range []string{"connected", "disconnected", "waiting"} {
		var calls []string
		err := switchSelection(path, target, func(cmd string) error {
			calls = append(calls, cmd)
			if cmd == "reload" {
				check(target)
				return errors.New("rejected")
			}
			check(previous)
			return nil
		}, func() string { return state })
		if err == nil {
			t.Fatal("accepted rejection")
		}
		want := "reload"
		if state != "connected" {
			want += ",connect"
		}
		if strings.Join(calls, ",") != want {
			t.Fatal(calls)
		}
		check(previous)
	}
	if err := switchSelection(path, target, func(cmd string) error {
		if cmd != "reload" {
			t.Fatal(cmd)
		}
		check(target)
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	check(target)
	if switchSelection(path, "invalid", nil, nil) == nil {
		t.Fatal("unknown server")
	}
	check(target)
}
func TestRemoveWhileWaiting(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	if a.ImportInto("first", "socks5://203.0.113.1:1080", "") != nil || a.ImportInto("other", "socks5://203.0.113.2:1080", "") != nil {
		t.Fatal("import")
	}
	a.wanted.Store(true)
	a.beforeConnect = true
	if err := a.Catalog("remove", "first", ""); err != nil {
		t.Fatal(err)
	}
	list, err := a.entries()
	if err != nil || len(list) != 1 || !list[0].Selected || !a.wanted.Load() {
		t.Fatal("lost selection or pending connection")
	}
	if err := a.Catalog("remove", "other", ""); err != nil {
		t.Fatal(err)
	}
	if a.wanted.Load() || a.beforeConnect {
		t.Fatal("recovery still enabled")
	}
}

func TestTCPMeasurement(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if measureTCP(t.Context(), listener.Addr().String()) <= 0 {
		t.Fatal("no TCP sample")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if measureTCP(ctx, listener.Addr().String()) != -1 {
		t.Fatal("cancelled sample")
	}
}
