package main

import "testing"

func TestClipboardClassification(t *testing.T) {
	for _, raw := range []string{"", "private unrelated text", "http://example.org", "https://user:pass@example.org", "https://example.org/a b", "https://example.org\nhttps://second.example.org", "socks5://example.org:8080\nnot a link"} {
		if clipboardData(raw) != (ClipboardData{}) {
			t.Fatal("unrecognized clipboard content exposed")
		}
	}
	if v := clipboardData("\ufeff https://example.org/feed\r\n"); !v.Subscription || v.Text != "https://example.org/feed" {
		t.Fatal("subscription")
	}
	if v := clipboardData("socks5://example.org:1080\nsocks5://example.org:1081"); v.Subscription || v.Text == "" {
		t.Fatal("links")
	}
}
