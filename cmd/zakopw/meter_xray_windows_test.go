package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"zakopw/internal/xray/meter"
)

func TestTrialMeterCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(withTrafficSession(context.Background()), 4*time.Second)
	defer cancel()
	s := ctx.Value(meterKey{}).(*meterSession)
	in, requests, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	responses, out, err := os.Pipe()
	if err != nil {
		requests.Close()
		t.Fatal(err)
	}
	defer out.Close()
	go s.serve(ctx, requests, responses)

	// A timed-out caller leaves an outstanding request. Deliver a late
	// reply with details. It must not be used by the next aggregate poll.
	first, abort := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { _, err := trafficSnapshot(first, true); done <- err }()
	var b [1]byte
	if _, err := io.ReadFull(in, b[:]); err != nil || b[0] != 1 {
		t.Fatal(b, err)
	}
	abort()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var table meter.Table
	f := table.Open(2099, 443, false)
	f.Download(5)
	if err := table.Serve(bytes.NewReader(b[:]), out); err != io.EOF {
		t.Fatal(err)
	}
	f.Download(7)
	f.Upload(8)
	go table.Serve(in, out)
	second, err := trafficSnapshot(ctx, false)
	if err != nil || second.DownloadTotal != 12 || len(second.Connections) != 0 {
		t.Fatal(second, err)
	}
	detail, err := trafficSnapshot(ctx, true)
	if err != nil || len(detail.Connections) != 1 {
		t.Fatal(detail, err)
	}
	flow := detail.Connections[0]
	if flow.Metadata.SourcePort != "2099" || flow.Metadata.DestinationPort != "443" || flow.Metadata.Network != "tcp" || flow.Download != 12 || flow.Upload != 8 {
		t.Fatal(flow)
	}
	cancel()
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("meter did not stop")
	}
}
