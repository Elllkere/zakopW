package main

import "testing"

func TestStandbyHysteresis(t *testing.T) {
	var s gatewayState
	steps := []struct{ primary, secondary, backup bool }{
		{true, true, false}, {false, true, false}, {false, true, false},
		{true, true, false},                                               // transient outage
		{false, true, false}, {false, true, false}, {false, false, false}, // no live backup
		{false, true, true},
		{true, true, true}, {true, true, true}, {false, true, true}, // brief recovery
		{true, true, true}, {true, true, true}, {true, true, false},
		{false, true, false}, {false, true, false}, {false, true, true},
		{false, false, true}, {true, false, false}, // return early if backup fails
	}
	for i, c := range steps {
		s.observe(c.primary, c.secondary)
		if s.backup != c.backup {
			t.Fatalf("step %d: %+v", i, s)
		}
	}
}
