package profiles

import (
	"strings"
	"time"
)

// Probe settings are data, never a provider-supplied route or an arbitrary
// request from LocalSystem. Both the importer and the service enforce this.
type PingConfig struct {
	Destination  string `json:"destination,omitempty"`
	Connectivity string `json:"connectivity,omitempty"`
	Interval     string `json:"interval,omitempty"`
	Sampling     int    `json:"sampling,omitempty"`
	Timeout      string `json:"timeout,omitempty"`
	HTTPMethod   string `json:"httpMethod,omitempty"`
}

func probeURL(raw string) bool {
	if raw == "" {
		return true
	}
	scheme, target, ok := strings.Cut(raw, "://")
	if !ok || (scheme != "https" && scheme != "http") {
		return false
	}
	switch target {
	case "www.gstatic.com/generate_204", "gstatic.com/generate_204", "connectivitycheck.gstatic.com/generate_204",
		"connectivitycheck.android.com/generate_204", "connectivitycheck.platform.hicloud.com/generate_204",
		"www.google.com/generate_204", "clients3.google.com/generate_204", "www.google.com/gen_204",
		"www.youtube.com/generate_204", "cp.cloudflare.com/generate_204", "www.cloudflare.com/cdn-cgi/trace",
		"www.msftconnecttest.com/connecttest.txt", "www.apple.com/library/test/success.html":
		return true
	}
	return false
}

func (p PingConfig) valid() bool {
	if !probeURL(p.Destination) || !probeURL(p.Connectivity) || p.Sampling < 0 || p.Sampling > 32 ||
		(p.HTTPMethod != "" && p.HTTPMethod != "GET" && p.HTTPMethod != "HEAD") {
		return false
	}
	if p.Interval != "" {
		d, err := time.ParseDuration(p.Interval)
		if err != nil || d < 10*time.Second || d > 24*time.Hour {
			return false
		}
	}
	if p.Timeout != "" {
		d, err := time.ParseDuration(p.Timeout)
		if err != nil || d < 100*time.Millisecond || d > time.Minute {
			return false
		}
	}
	return true
}

// Retain the previous defaults for catalogs without provider settings.
func (p PingConfig) Settings() map[string]any {
	v := map[string]any{"destination": "https://www.gstatic.com/generate_204", "interval": "60s", "sampling": 2, "timeout": "5s"}
	for k, s := range map[string]string{"destination": p.Destination, "connectivity": p.Connectivity, "interval": p.Interval, "timeout": p.Timeout, "httpMethod": p.HTTPMethod} {
		if s != "" {
			v[k] = s
		}
	}
	if p.Sampling > 0 {
		v["sampling"] = p.Sampling
	}
	return v
}
