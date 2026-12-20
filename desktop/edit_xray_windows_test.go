package main

import (
	"testing"
	"zakopw/internal/profiles"
)

func TestDesktopTransportClipboard(t *testing.T) {
	f := profiles.Formats{}
	const peer = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&type="
	both := peer + "xhttp&mode=auto\n" + peer + "grpc&serviceName=test"
	if got := parseClipboard(both, f); got.Text != both || got.Subscription {
		t.Fatal("supported transports missing")
	}
	for _, line := range []string{both + "&insecure=1", peer + "ws&fm=bad", both + "\nunknown://example.org:1080"} {
		if parseClipboard(line, f) != (ClipboardData{}) {
			t.Fatal("invalid clipboard exposed")
		}
	}
	if clipboardData(both).Text != both {
		t.Fatal("default clipboard must support Xray transports")
	}
}
