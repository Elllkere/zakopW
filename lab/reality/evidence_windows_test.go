package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Replay only the redacted guest assertions. No network or private input.
func recorded(t *testing.T, run string, required ...string) string {
	t.Helper()
	return recordedIn(t, "2026-12-18-reality", run, required...)
}

func recordedIn(t *testing.T, suite, run string, required ...string) string {
	t.Helper()
	root := filepath.Join("..", "..", "docs", "evidence")
	if _, err := os.Stat(root); os.IsNotExist(err) {
		t.Skip("local VM recordings unavailable in source distribution")
	}
	dir := filepath.Join(root, suite, run)
	data, e := os.ReadFile(filepath.Join(dir, "result.txt"))
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n")
	var result strings.Builder
	for _, line := range lines {
		if line == "" {
			continue
		}
		if len(line) < 10 || strings.ContainsAny(line[9:], ":@/\\.") {
			t.Fatal("unexpected report format")
		}
		result.WriteString(line[9:] + "\n")
	}
	s := result.String()
	remain := s
	for _, key := range append(required, "PASS REALITY", "driver stop=0", "END REALITY") {
		_, tail, ok := strings.Cut(remain, key+"\n")
		if !ok {
			t.Fatalf("missing or misplaced %s", key)
		}
		remain = tail
	}
	var event struct {
		Event string
		Data  struct {
			Guest  bool
			Reason string
		}
	}
	shutdown, e := os.ReadFile(filepath.Join(dir, "shutdown.json"))
	if e != nil || json.Unmarshal(shutdown, &event) != nil || event.Event != "SHUTDOWN" || !event.Data.Guest || event.Data.Reason != "guest-shutdown" {
		t.Fatal("guest shutdown not confirmed")
	}
	return s
}

func TestRecordedRealityDatagrams(t *testing.T) {
	recorded(t, "run50", "IMPORT subscription matched", "BASELINE stun verified", "BASELINE h3 verified", "CONNECTED",
		"PAIR direct=true selectedTun=true tls=true changedExit=true",
		"UDP stun direct=true selectedTun=true reply=true sameTarget=true proxyExit=true",
		"UDP h3 direct=true selectedTun=true reply=true sameTarget=true proxyExit=true",
		"DOMAIN fake=true tun=true tls=true sameProxy=true", "UDP CORE tun=2 vless=4", "CORE tun=2 vless=4 clean=true",
		"AFTER restored=true", "AFTER stun restored=true", "AFTER h3 restored=true")
}

func TestRecordedRealityVoice(t *testing.T) {
	s := recorded(t, "run51", "IMPORT subscription matched", "VOICE proxyExit=true", "DISCORD started")
	active, web, probes, total := 0, 0, 0, 0
	confirmed := false
	pause, first, second := 0, 0, 0
	rejoined := false
	for _, line := range strings.Split(s, "\n") {
		var apps, tcp, plain, udp, stun, high, other, both, up, down, direct int
		if strings.HasPrefix(line, "VOICE apps=") {
			_, e := fmt.Sscanf(line, "VOICE apps=%d tcp=%d plain=%d udp=%d stun=%d high=%d other=%d both=%d up=%d down=%d direct=%d", &apps, &tcp, &plain, &udp, &stun, &high, &other, &both, &up, &down, &direct)
			if e != nil || plain != 0 || direct < probes || direct > probes+1 {
				t.Fatal("inconsistent sample or direct Discord socket")
			}
			total++
			probes = direct
			if tcp > 0 {
				web++
			}
			if both > 0 {
				if apps == 0 || udp == 0 || high+other < both || up <= 0 || down <= 0 {
					t.Fatal("missing UDP evidence")
				}
				active++
				if pause >= 3 && first >= 2 {
					rejoined = true
				}
				if rejoined {
					second++
				} else {
					first++
				}
				pause = 0
			} else if first >= 2 && high+other == 0 {
				pause++
			} else if pause < 3 {
				pause = 0
			}
		}
		if strings.HasPrefix(line, "VOICE active=") {
			var a, w, d, m, v int
			_, e := fmt.Sscanf(line, "VOICE active=%d web=%d direct=%d misses=%d vless=%d", &a, &w, &d, &m, &v)
			confirmed = e == nil && a == active && w == web && d == probes && m == 0 && v > 0
		}
	}
	if first < 2 || second < 2 || !confirmed || active < 2 || web == 0 || probes < 2 || probes != (total+2)/3 {
		t.Fatal("missing counters or failed control")
	}
}
