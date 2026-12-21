// Package meter is shared by the Windows controller and the temporary
// Xray build. Only already-routed TUN -> upstream payload enters this table.
package meter

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

const (
	RequestEnv = "ZAKOPW_METER_REQUEST"
	ReplyEnv   = "ZAKOPW_METER_REPLY"
	maxFlows   = 4096
	version    = 2
)

type Table struct {
	up, down atomic.Uint64
	mu       sync.Mutex
	next     uint64
	live     map[*Flow]struct{}
}

type Flow struct {
	id            uint64
	table         *Table
	up, down      atomic.Uint64
	local, remote uint16
	udp           bool
}

func (t *Table) Open(local, remote uint16, udp bool) *Flow {
	f := &Flow{table: t, local: local, remote: remote, udp: udp}
	t.mu.Lock()
	t.next++
	f.id = t.next
	if t.live == nil {
		t.live = make(map[*Flow]struct{})
	}
	t.live[f] = struct{}{}
	t.mu.Unlock()
	return f
}

func (f *Flow) Close() {
	f.table.mu.Lock()
	delete(f.table.live, f)
	f.table.mu.Unlock()
}

func (f *Flow) Upload(n uint64) {
	f.up.Add(n)
	f.table.up.Add(n)
}

func (f *Flow) Download(n uint64) {
	f.down.Add(n)
	f.table.down.Add(n)
}

// Fixed width records have no space for hostnames, addresses, paths or keys.
type Totals struct {
	Version  uint8
	Up, Down uint64
	Active   uint32
}

type Record struct {
	ID            uint64
	Up, Down      uint64
	Local, Remote uint16
	UDP           bool
}

func (t *Table) snapshot(details bool) (Totals, []Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var rows []Record
	if details && len(t.live) <= maxFlows {
		rows = make([]Record, 0, len(t.live))
		for f := range t.live {
			rows = append(rows, Record{f.id, f.up.Load(), f.down.Load(), f.local, f.remote, f.udp})
		}
	}
	return Totals{version, t.up.Load(), t.down.Load(), uint32(len(t.live))}, rows
}

// A slow or disconnected controller never holds the flow lock during I/O.
// Totals include closed transfers even when the detail limit is exceeded.
func (t *Table) Serve(in io.Reader, out io.Writer) error {
	var req [1]byte
	for {
		if _, err := io.ReadFull(in, req[:]); err != nil {
			return err
		}
		if req[0] > 1 {
			return errors.New("invalid meter request")
		}
		totals, rows := t.snapshot(req[0] == 1)
		if err := binary.Write(out, binary.LittleEndian, totals); err != nil {
			return err
		}
		if len(rows) > 0 {
			if err := binary.Write(out, binary.LittleEndian, rows); err != nil {
				return err
			}
		}
	}
}

func Read(in io.Reader, out io.Writer, details bool) (Totals, []Record, error) {
	var h Totals
	if err := binary.Write(out, binary.LittleEndian, details); err != nil {
		return h, nil, err
	}
	if err := binary.Read(in, binary.LittleEndian, &h); err != nil {
		return h, nil, err
	}
	if h.Version != version {
		return h, nil, errors.New("incompatible meter")
	}
	if !details || h.Active == 0 {
		return h, nil, nil
	}
	if h.Active > maxFlows {
		return h, nil, ErrLimit
	}
	rows := make([]Record, h.Active)
	err := binary.Read(in, binary.LittleEndian, rows)
	return h, rows, err
}

var ErrLimit = errors.New("too many active flows for detailed statistics")
