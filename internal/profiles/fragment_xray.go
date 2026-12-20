package profiles

import (
	"encoding/json"
	strict "encoding/json/v2"
	"strconv"
	"strings"
)

// Only comparable, bounded settings cross the service boundary. The runtime
// layer type and nesting are fixed here, never supplied by the catalog.
type fragment struct {
	Packets, Lengths, Delays, MaxSplit string
}
type fragments [4]fragment

type span string

func (r *span) UnmarshalJSON(b []byte) error {
	var value string
	if len(b) > 0 && b[0] == '"' {
		if err := json.Unmarshal(b, &value); err != nil {
			return badLink
		}
	} else {
		value = string(b)
	}
	if !validSpan(value, 0, 65535) {
		return badLink
	}
	*r = span(value)
	return nil
}

func validSpan(v string, min, max uint64) bool {
	left, right, pair := strings.Cut(v, "-")
	a, e := strconv.ParseUint(left, 10, 16)
	if e != nil || a < min || a > max {
		return false
	}
	if !pair {
		return true
	}
	b, e := strconv.ParseUint(right, 10, 16)
	return e == nil && a <= b && b <= max
}

type fragmentSettings struct {
	Packets  string `json:"packets,omitempty"`
	Length   span   `json:"length,omitempty"`
	Lengths  []span `json:"lengths,omitempty"`
	Delay    span   `json:"delay,omitempty"`
	Delays   []span `json:"delays,omitempty"`
	MaxSplit span   `json:"maxSplit,omitempty"`
}
type fragmentLayer struct {
	Type     string           `json:"type"`
	Settings fragmentSettings `json:"settings"`
}
type fragmentMask struct {
	TCP []fragmentLayer `json:"tcp"`
}

func spanList(one span, many []span, min, max uint64) (string, error) {
	if one != "" {
		if many != nil {
			return "", badLink
		}
		many = []span{one}
	}
	if len(many) > 32 {
		return "", badLink
	}
	var parts []string
	for _, v := range many {
		if !validSpan(string(v), min, max) {
			return "", badLink
		}
		parts = append(parts, string(v))
	}
	return strings.Join(parts, ","), nil
}

func parseFragments(data []byte) (fragments, error) {
	var result fragments
	if len(data) == 0 {
		return result, nil
	}
	var m fragmentMask
	if len(data) > 8192 || strict.Unmarshal(data, &m, strict.RejectUnknownMembers(true)) != nil || len(m.TCP) == 0 || len(m.TCP) > len(result) {
		return fragments{}, badLink
	}
	for i, layer := range m.TCP {
		c := layer.Settings
		packets := strings.ToLower(c.Packets)
		if layer.Type != "fragment" || (packets != "" && packets != "tlshello" && !validSpan(packets, 1, 65535)) {
			return fragments{}, badLink
		}
		lengths, e := spanList(c.Length, c.Lengths, 1, 65535)
		if e != nil || lengths == "" {
			return fragments{}, badLink
		}
		delays, e := spanList(c.Delay, c.Delays, 0, 1000)
		if e != nil {
			return fragments{}, badLink
		}
		result[i] = fragment{packets, lengths, delays, string(c.MaxSplit)}
	}
	return result, nil
}

func (f fragments) mask() json.RawMessage {
	var m fragmentMask
	for _, v := range f {
		if v == (fragment{}) {
			break
		}
		c := fragmentSettings{Packets: v.Packets, MaxSplit: span(v.MaxSplit)}
		for part := range strings.SplitSeq(v.Lengths, ",") {
			c.Lengths = append(c.Lengths, span(part))
		}
		if v.Delays != "" {
			for part := range strings.SplitSeq(v.Delays, ",") {
				c.Delays = append(c.Delays, span(part))
			}
		}
		m.TCP = append(m.TCP, fragmentLayer{"fragment", c})
	}
	if len(m.TCP) == 0 {
		return nil
	}
	raw, _ := json.Marshal(m)
	return raw
}
