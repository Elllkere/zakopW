package profiles

import (
	"encoding/json"
	strict "encoding/json/v2"
	"strconv"
	"strings"
)

// These are the only extra transport fields that may reach the service.
// Keep the types comparable for identity matching during refresh.
type numberRange string

func (r *numberRange) UnmarshalJSON(raw []byte) error {
	s := string(raw)
	if strings.HasPrefix(s, "\"") && json.Unmarshal(raw, &s) != nil {
		return badLink
	}
	if len(s) > 21 {
		return badLink
	}
	*r = numberRange(s)
	return nil
}
func (r numberRange) valid(min, max uint64) bool {
	if r == "" || r == "0" {
		return true
	}
	a, b, pair := strings.Cut(string(r), "-")
	x, e := strconv.ParseUint(a, 10, 31)
	if e != nil || x < min || x > max {
		return false
	}
	if !pair {
		return true
	}
	y, e := strconv.ParseUint(b, 10, 31)
	return e == nil && x <= y && y <= max
}

type xmuxOptions struct {
	MaxConcurrency   numberRange `json:"maxConcurrency,omitempty"`
	MaxConnections   numberRange `json:"maxConnections,omitempty"`
	CMaxReuseTimes   numberRange `json:"cMaxReuseTimes,omitempty"`
	HMaxRequestTimes numberRange `json:"hMaxRequestTimes,omitempty"`
	HMaxReusableSecs numberRange `json:"hMaxReusableSecs,omitempty"`
	HKeepAlivePeriod int32       `json:"hKeepAlivePeriod,omitempty"`
}
type xhttpOptions struct {
	xhttpTuning
	Download downloadSettings `json:"downloadSettings,omitzero"`
}
type xhttpTuning struct {
	Headers      struct{}    `json:"headers,omitzero"`
	Padding      numberRange `json:"xPaddingBytes,omitempty"`
	NoGRPCHeader bool        `json:"noGRPCHeader,omitempty"`
	NoSSEHeader  bool        `json:"noSSEHeader,omitempty"`
	PostBytes    numberRange `json:"scMaxEachPostBytes,omitempty"`
	Interval     numberRange `json:"scMinPostsIntervalMs,omitempty"`
	StreamSecs   numberRange `json:"scStreamUpServerSecs,omitempty"`
	Buffered     uint32      `json:"scMaxBufferedPosts,omitempty"`
	// Older exporters include this server setting. Keep it separate from XMUX.
	Concurrent uint32      `json:"scMaxConcurrentPosts,omitempty"`
	Xmux       xmuxOptions `json:"xmux,omitzero"`
}
type quicOptions struct {
	Congestion string `json:"congestion,omitempty"`
	InitStream uint32 `json:"initStreamReceiveWindow,omitempty"`
	MaxStream  uint32 `json:"maxStreamReceiveWindow,omitempty"`
	InitConn   uint32 `json:"initConnectionReceiveWindow,omitempty"`
	MaxConn    uint32 `json:"maxConnectionReceiveWindow,omitempty"`
	Idle       uint32 `json:"maxIdleTimeout,omitempty"`
	KeepAlive  uint32 `json:"keepAlivePeriod,omitempty"`
}

func optionJSON[T comparable](v T) string {
	var zero T
	if v == zero {
		return ""
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

func readOptions(raw string, v any) error {
	if len(raw) > 16384 {
		return badLink
	}
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "{") {
		raw, _ = decode(raw)
	}
	if !strings.HasPrefix(raw, "{") || len(raw) > 8192 || strict.Unmarshal([]byte(raw), v, strict.RejectUnknownMembers(true)) != nil {
		return badLink
	}
	return nil
}

func parseExtra(raw string) (xhttpOptions, error) {
	var x xhttpOptions
	if readOptions(raw, &x) != nil {
		return x, badLink
	}
	if !x.xhttpTuning.valid() {
		return x, badLink
	}
	return x, nil
}
func (x xhttpTuning) valid() bool {
	m := x.Xmux
	if !x.Padding.valid(1, 65535) || !x.PostBytes.valid(1, 16<<20) || !x.Interval.valid(0, 60000) || !x.StreamSecs.valid(1, 86400) || x.Buffered > 4096 || x.Concurrent > 4096 ||
		!m.MaxConcurrency.valid(1, 4096) || !m.MaxConnections.valid(1, 4096) || !m.CMaxReuseTimes.valid(1, 1<<24) || !m.HMaxRequestTimes.valid(1, 1<<24) || !m.HMaxReusableSecs.valid(1, 31536000) || m.HKeepAlivePeriod < 0 || m.HKeepAlivePeriod > 86400 ||
		(m.MaxConnections != "" && m.MaxConnections != "0" && m.MaxConcurrency != "" && m.MaxConcurrency != "0") {
		return false
	}
	return true
}

type quicMask struct {
	Params *quicOptions `json:"quicParams"`
}

func parseQUIC(raw string) (quicOptions, error) {
	var m quicMask
	if readOptions(raw, &m) != nil || m.Params == nil {
		return quicOptions{}, badLink
	}
	p := *m.Params
	switch p.Congestion {
	case "", "bbr", "reno", "brutal":
	default:
		return p, badLink
	}
	for _, window := range []uint32{p.InitStream, p.MaxStream, p.InitConn, p.MaxConn} {
		if window != 0 && (window < 16384 || window > 256<<20) {
			return p, badLink
		}
	}
	if (p.MaxStream != 0 && p.InitStream > p.MaxStream) || (p.MaxConn != 0 && p.InitConn > p.MaxConn) ||
		(p.Idle != 0 && (p.Idle < 4 || p.Idle > 120)) || (p.KeepAlive != 0 && (p.KeepAlive < 2 || p.KeepAlive > 60)) {
		return p, badLink
	}
	return p, nil
}
func (p quicOptions) mask() string {
	if p == (quicOptions{}) {
		return ""
	}
	return optionJSON(quicMask{&p})
}
