package main

import (
	"testing"
)

func TestDesktopTransportClipboard(t *testing.T) {
	const peer = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&type="
	both := peer + "xhttp&mode=auto\n" + peer + "grpc&serviceName=test"
	if got := clipboardData(both); got.Text != both || got.Subscription {
		t.Fatal("supported transports missing")
	}
	for _, line := range []string{both + "&insecure=1", peer + "ws&fm=bad", both + "\nunknown://example.org:1080"} {
		if clipboardData(line) != (ClipboardData{}) {
			t.Fatal("invalid clipboard exposed")
		}
	}
}
