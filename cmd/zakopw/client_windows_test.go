package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

func TestActivationFailureToken(t *testing.T) {
	var out strings.Builder
	err := clientLoop(t.Context(), strings.NewReader("connect\n"), &out,
		func() (policy.Plan, error) { return policy.Plan{}, nil },
		func(context.Context, policy.Plan, func()) error {
			return errors.Join(desk.ErrLocalDNS, errors.New("private detail"))
		})
	if err != nil || out.String() != "OK ready disconnected 0\nERROR connect disconnected 0 local-dns\n" {
		t.Fatal("expected only the DNS failure token", err)
	}
}

func TestLifecycleCommands(t *testing.T) {
	var output strings.Builder
	reads, started, stopped := 0, 0, 0
	read := func() (policy.Plan, error) {
		reads++
		if reads == 2 {
			return policy.Plan{}, errors.New("bad profile")
		}
		return policy.Plan{}, nil
	}
	run := func(ctx context.Context, _ policy.Plan, ready func()) error {
		started++
		ready()
		<-ctx.Done()
		stopped++
		return nil
	}
	err := clientLoop(context.Background(), strings.NewReader("connect\nconnect\nreload\nstatus\nreload\ndisconnect\ndisconnect\nconnect\n"), &output, read, run)
	want := "OK ready disconnected 0\nOK connect connected 1\nOK connect connected 1\nERROR reload connected 1 bad profile\nOK status connected 1\nOK reload connected 2\nOK disconnect disconnected 2\nOK disconnect disconnected 2\nOK connect connected 3\n"
	if err != nil || output.String() != want || started != 3 || stopped != 3 {
		t.Fatal(output.String(), err, started, stopped)
	}
}
func TestFailedStartupDoesNotAcknowledgeConnection(t *testing.T) {
	var out strings.Builder
	err := clientLoop(context.Background(), strings.NewReader("connect\nstatus\nquit\n"), &out, func() (policy.Plan, error) { return policy.Plan{}, nil }, func(context.Context, policy.Plan, func()) error { return errors.New("no DNS") })
	if err != nil || !strings.Contains(out.String(), "ERROR connect disconnected 0") || !strings.Contains(out.String(), "OK status disconnected 0") {
		t.Fatal(out.String(), err)
	}
}

func TestLabCountersRedaction(t *testing.T) {
	var out strings.Builder
	f := coreFlow{Upload: 40, Download: 70, Chains: []string{"upstream"}}

	f.Metadata.SourcePort = "21100"
	f.Metadata.DestinationPort = "50123"
	f.Metadata.Type = "tun/capture"
	f.Metadata.Network = "udp"
	labCounters(&out, []coreFlow{f})
	f.Chains = []string{"direct"}
	labCounters(&out, []coreFlow{f})
	if out.String() != "FLOW udp 21100 high 40 70\n" {
		t.Fatal("unexpected output")
	}
	out.Reset()
	f.Chains = []string{"upstream"}
	f.serial = 9
	f.Metadata.DestinationPort = "19302"
	labCounters(&out, []coreFlow{f})
	if out.String() != "FLOW udp 21100 stun 40 70 9\n" {
		t.Fatal("unexpected trial output")
	}
}
