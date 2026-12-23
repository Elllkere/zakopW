package profiles

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

var (
	ErrSubscriptionURL       = errors.New("invalid HTTPS subscription URL")
	ErrSubscriptionRateLimit = errors.New("subscription HTTP status 429")
	ErrSubscriptionFormat    = errors.New("invalid or unsupported subscription contents")
	ErrSubscriptionTLS       = errors.New("subscription certificate verification failed")
	ErrSubscriptionTimeout   = errors.New("subscription request timed out")
	ErrRealityNotFound       = errors.New("no matching Reality entry")
	ErrNoRealityLinks        = errors.New("subscription contains no VLESS links")
	ErrUnsupportedReality    = errors.New("no supported Reality links")
	ErrRealityOptions        = errors.New("different options on the same Reality server")
)

func fetch(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	return download(ctx, client, address, nil, nil)
}

func ValidSubscriptionURL(address string) bool {
	u, e := url.Parse(address)
	return !(e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(address) > 8192 || strings.ContainsAny(address, " \t\r\n"))
}

func download(ctx context.Context, client *http.Client, address string, interval *int, usage *Usage) ([]byte, error) {
	return downloadAs(ctx, client, address, interval, usage, false)
}
func downloadAs(ctx context.Context, client *http.Client, address string, interval *int, usage *Usage, structured bool) ([]byte, error) {
	if !ValidSubscriptionURL(address) {
		return nil, ErrSubscriptionURL
	}
	req, e := http.NewRequestWithContext(ctx, "GET", address, nil)
	if e != nil {
		return nil, errors.New("invalid subscription request")
	}
	req.Header.Set("User-Agent", "zakopW/1")
	if structured {
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Happ/2.0 zakopW/1")
	}
	res, e := client.Do(req)
	if e != nil {
		// Never propagate a transport error containing the subscription URL.
		var cert *tls.CertificateVerificationError
		if errors.As(e, &cert) {
			return nil, ErrSubscriptionTLS
		}
		if errors.Is(e, context.DeadlineExceeded) {
			return nil, ErrSubscriptionTimeout
		}
		return nil, errors.New("subscription request failed")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests {
		return nil, ErrSubscriptionRateLimit
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("subscription HTTP status %d", res.StatusCode)
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if e != nil || len(raw) > maxBytes {
		return nil, errors.New("unreadable or oversized subscription")
	}
	if interval != nil {
		*interval = 0
		if values := res.Header.Values("Profile-Update-Interval"); len(values) == 1 {
			if h, err := strconv.ParseUint(strings.TrimSpace(values[0]), 10, 31); err == nil {
				*interval = int(h)
			}
		}
	}
	if usage != nil {
		*usage = parseUsage(res.Header.Values("Subscription-Userinfo"))
	}
	return raw, nil
}

// RealityLink extracts a single supported connection from a possibly mixed
// subscription. It never silently substitutes a different server for a
// requested one. The desktop catalog handles unavailable rows separately.
func RealityLink(ctx context.Context, client *http.Client, address, wanted string) (string, error) {
	body, err := fetch(ctx, client, address)
	if err != nil {
		return "", err
	}
	return findReality(body, wanted)
}

// SubscriptionPair returns only the two requested profiles from a single
// HTTPS response. Never select a different Hysteria server by position.
func SubscriptionPair(ctx context.Context, client *http.Client, address, reality, hy2 string) (string, string, error) {
	body, err := fetch(ctx, client, address)
	if err != nil {
		return "", "", err
	}
	return matchPair(body, reality, hy2)
}

func matchPair(body []byte, reality, hy2 string) (string, string, error) {
	h, err := parseConnection(hy2)
	if reality == "" || err != nil || h.Scheme != "hysteria2" {
		return "", "", badLink
	}
	v, err := findReality(body, reality)
	if err != nil {
		return "", "", err
	}
	raw, err := linkText(body)
	if err != nil {
		return "", "", err
	}
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "hy2://") && !strings.HasPrefix(line, "hysteria2://") {
			continue
		}
		if s, e := parseConnection(line); e == nil && identity(s) == identity(h) {
			return v, line, nil
		}
	}
	return "", "", errors.New("no matching Hysteria2 entry")
}

func findReality(body []byte, wanted string) (string, error) {
	var match Server
	var err error
	if wanted != "" {
		match, err = parseConnection(wanted)
		if err != nil || match.Scheme != "vless" || match.PublicKey == "" {
			return "", badLink
		}
	}
	raw, err := linkText(body)
	if err != nil {
		return "", err
	}
	reason := ErrNoRealityLinks
	var candidate string
	var chosen Server
	best := 0
	ambiguous := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "vless://") {
			continue
		}
		if reason == ErrNoRealityLinks {
			reason = ErrUnsupportedReality
		}
		s, err := parseConnection(line)
		if err != nil || s.PublicKey == "" {
			continue
		}
		if wanted == "" || identity(match) == identity(s) {
			return line, nil
		}
		if reason == ErrUnsupportedReality {
			reason = ErrRealityNotFound
		}
		if s.Host != match.Host || s.Port != match.Port || s.User != match.User || s.PublicKey != match.PublicKey {
			continue
		}
		reason = ErrRealityOptions
		if s.Transport != match.Transport || s.Flow != match.Flow || s.desktopFields != match.desktopFields || s.Path != match.Path || s.WSHost != match.WSHost {
			continue
		}
		// The authenticated subscription supplies the complete current
		// record. Never splice fields from two different exports.
		rank := 1
		if s.SNI == match.SNI && s.Fingerprint == match.Fingerprint && s.ALPN == match.ALPN {
			rank = 2
		}
		if rank > best {
			best, chosen, candidate, ambiguous = rank, identity(s), line, false
		} else if rank == best && chosen != identity(s) {
			ambiguous = true
		}
	}
	if candidate != "" && !ambiguous {
		return candidate, nil
	}
	return "", reason
}
