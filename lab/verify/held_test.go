package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHeldEdits(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-held-edits")
	raw, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	obs, err := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	if err = compareHeld(log, obs); err != nil {
		t.Fatal(err)
	}
	if checkHeld(log, obs, true) == nil {
		t.Fatal("baseline without retirement accepted")
	}
	for _, marker := range []string{"HELD 2 p4t", "FRESH 3 d4s", "MID 1 c4u", "FINISHED p", "LOOKUP 4 cdn", "PASS HELD", "driver stop=0"} {
		if compareHeld(strings.Replace(log, marker, "LOST", 1), obs) == nil {
			t.Fatalf("accepted corrupted %s", marker)
		}
	}
	if compareHeld(strings.Replace(log, "STAGE 3 ", "STAGE 3 9", 1), obs) == nil {
		t.Fatal("accepted controller restart")
	}
	for _, token := range []string{"zwk4ti00000001", "zwj6sC00000001", "zwi4sc00000001"} {
		found := false
		for i, o := range obs {
			if o.token != token {
				continue
			}
			found = true
			obs[i].target = "unexpected"
			if compareHeld(log, obs) == nil {
				t.Fatalf("accepted wrong destination %s", token)
			}
			obs[i] = o
			break
		}
		if !found {
			t.Fatalf("no fixture token %s", token)
		}
	}
}

func TestRetiredEdits(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-retired")
	raw, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	obs, err := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	if err = checkHeld(log, obs, true); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"REBOUND 6 p4u", "RELEASED", "first.err retirement clean", "first.err retired flows="} {
		if checkHeld(strings.Replace(log, marker, "missing", 1), obs, true) == nil {
			t.Fatalf("accepted corrupted %s", marker)
		}
	}
	// A send without an echo still violates the retirement guarantee.
	for _, o := range obs {
		if o.token == "zwq4ua00000001" {
			o.token = "zwq4ub00000001"
			if checkHeld(log, append(obs, o), true) == nil {
				t.Fatal("accepted packet from old direct flow")
			}
			return
		}
	}
	t.Fatal("missing initial direct UDP frame")
}
