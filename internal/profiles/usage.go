package profiles

import (
	"strconv"
	"strings"
)

// Usage is a snapshot from the last successful subscription refresh.
// Missing fields are distinct from an explicitly unlimited plan.
type Usage struct {
	Used, Total                  uint64
	Expires                      int64
	HasUsed, HasTotal, HasExpiry bool
}

func parseUsage(headers []string) Usage {
	if len(headers) != 1 {
		return Usage{}
	}
	fields := map[string]string{}
	for _, field := range strings.Split(headers[0], ";") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if _, duplicate := fields[key]; duplicate {
			value = ""
		}
		fields[key] = strings.TrimSpace(value)
	}
	number := func(key string) (uint64, bool) {
		v, err := strconv.ParseUint(fields[key], 10, 64)
		return v, err == nil
	}
	var info Usage
	if total, ok := number("total"); ok {
		info.Total, info.HasTotal = total, true
	}
	up, uok := number("upload")
	down, dok := number("download")
	if uok && dok && up+down >= up {
		info.Used, info.HasUsed = up+down, true
	}
	if expiry, ok := number("expire"); ok && expiry <= 253402300799 {
		info.Expires, info.HasExpiry = int64(expiry), true
	}
	return info
}
