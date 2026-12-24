package desk

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func TestLocalProtocol(t *testing.T) {
	name, acl, e := endpoint()
	if e != nil {
		t.Fatal(e)
	}
	name += fmt.Sprintf("-test-%d", os.Getpid())
	l, e := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: acl})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, l, func(r io.Reader, w io.Writer) error {
			fmt.Fprintln(w, "OK ready disconnected 0")
			state := "disconnected"
			s := bufio.NewScanner(r)
			for s.Scan() {
				if s.Text() == "traffic" {
					fmt.Fprintln(w, "OK traffic connected 3 5522110033 1024")
					continue
				}
				if s.Text() == "connect" {
					state = "connected"
				}
				if s.Text() == "disconnect" {
					state = "disconnected"
				}
				if s.Text() == "reload" {
					fmt.Fprintln(w, "ERROR reload connected 1 example-private-details")
					fmt.Fprintln(w, "ERROR session disconnected 1 lost")
					state = "disconnected"
					continue
				}
				fmt.Fprintln(w, "OK", s.Text(), state, 1)
			}
			return s.Err()
		})
	}()
	for _, step := range []struct {
		action, state string
		fail          bool
	}{
		{"status", "disconnected", false}, {"connect", "connected", false}, {"status", "connected", false},
		{"reload", "connected", true}, {"status", "disconnected", false}, {"disconnect", "disconnected", false}, {"quit", Offline, true},
	} {
		got, err := exchange(name, step.action)
		if got != step.state || (err != nil) != step.fail {
			t.Fatalf("%s: %v %v", step.action, got, err)
		}
	}
	var rate Rate
	if _, e := request(name, "traffic", &rate); e != nil || rate != (Rate{3, 5522110033, 1024}) {
		t.Fatal(rate, e)
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("listener did not stop")
	}
}

func TestFailureReplyCodes(t *testing.T) {
	for code, err := range failureReplies {
		if code < 2 {
			continue
		}
		if FailureToken(fmt.Errorf("activation stopped: %w", err)) != err.Error() {
			t.Fatal("lost failure token", code)
		}
		fields := []string{"ERROR", "connect", "disconnected", "0", err.Error()}
		if got := replyCode(fields); int(got) != code || got < 2 {
			t.Fatal(got)
		}
		if replyCode(append(fields, "details")) != 0 {
			t.Fatal("unexpected error classification")
		}
	}
	if replyCode([]string{"OK", "connect", "connected", "1"}) != 1 {
		t.Fatal("old success code changed")
	}
}
