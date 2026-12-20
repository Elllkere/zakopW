//go:build xraylab

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"zakopw/internal/profiles"
)

func init() { trialLinks = testTrialLinks }

// Fetch once. Only the transport class and outcome leave the disposable VM.
func testTrialLinks(file string) bool {
	b, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	defer clear(b)
	var address string
	for line := range strings.SplitSeq(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		if profiles.ValidSubscriptionURL(strings.TrimSpace(line)) {
			address = strings.TrimSpace(line)
			break
		}
	}
	raw := strings.TrimPrefix(string(b), "\ufeff")
	if address != "" {
		body, err := profiles.TrialSubscription(context.Background(), client(transport(), 22*time.Second), address)
		if err != nil {
			fmt.Println("LINK fetch=false")
			return false
		}
		raw = body + "\n" + raw
	}
	base := call("control", "1.1.1.1")
	if base.Exit == "" || base.Local != direct {
		return false
	}
	passed := true
	for _, kind := range []string{"xhttp", "grpc", "finalmask"} {
		found, parsed, ok := false, false, false
		tries := 0
		stage := "absent"
		for line := range strings.SplitSeq(raw, "\n") {
			line = strings.TrimSpace(line)
			u, e := url.Parse(line)
			if e != nil || u.Scheme != "vless" {
				continue
			}
			q := u.Query()
			typ := q.Get("type")
			if !(kind == "finalmask" && q.Has("fm") || kind == "xhttp" && (typ == "xhttp" || typ == "splithttp") || kind == "grpc" && typ == "grpc") {
				continue
			}
			found = true
			if _, e := profiles.ParseTrialVLESS(line); e != nil {
				if !parsed {
					stage = "parameters"
					switch {
					case q.Has("extra"):
						stage = "extra"
					case q.Get("flow") != "" && (typ == "xhttp" || typ == "grpc"):
						stage = "flow"
					case q.Get("security") != "tls" && q.Get("security") != "reality":
						stage = "security"
					case q.Get("encryption") != "" && q.Get("encryption") != "none":
						stage = "encryption"
					}
				}
				continue
			}
			parsed = true
			tries++
			stage = probeTrialLink(line, base)
			ok = stage == "passed"
			if ok || tries >= 2 {
				break
			}
		}
		fmt.Printf("LINK %s found=%t parsed=%t httpsTun=%t stage=%s\n", kind, found, parsed, ok, stage)
		passed = passed && ok
	}
	return passed
}

func probeTrialLink(line string, base observation) string {
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "C:\\Lab\\zakopw.exe", "lab-client", "selective.json", "-")
	in, e := cmd.StdinPipe()
	if e != nil {
		return "pipe"
	}
	defer in.Close()
	out, e := cmd.StdoutPipe()
	if e != nil || cmd.Start() != nil {
		return "start"
	}
	read := bufio.NewScanner(out)
	ack := func(command string) bool {
		for read.Scan() {
			if strings.HasPrefix(read.Text(), "ERROR ") {
				return false
			}
			if strings.HasPrefix(read.Text(), "OK "+command+" ") {
				return true
			}
		}
		return false
	}
	stage := "activation"
	if binary.Write(in, binary.BigEndian, uint32(len(line))) == nil {
		fmt.Fprint(in, line, "connect\n")
		if ack("connect connected") {
			via := call("selected", "1.1.1.1")
			other := call("control", "1.1.1.1")
			stage = "https"
			if via.Local == tun && via.Exit != "" && via.Exit != base.Exit && other.Local == direct && other.Exit == base.Exit {
				stage = "passed"
			}
		}
	}
	fmt.Fprintln(in, "quit")
	clean := ack("quit disconnected")
	in.Close()
	if cmd.Wait() != nil || !clean {
		return "teardown"
	}
	return stage
}
