package meter

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
)

func sample(t *testing.T, table *Table, details bool) (Totals, []Record, error) {
	t.Helper()
	var requests, replies bytes.Buffer
	if err := binary.Write(&requests, binary.LittleEndian, details); err != nil {
		t.Fatal(err)
	}
	if err := table.Serve(&requests, &replies); err != io.EOF {
		t.Fatal(err)
	}
	h, rows, err := Read(&replies, &requests, details)
	if replies.Len() != 0 {
		t.Fatal("unread data")
	}
	return h, rows, err
}

func TestProxyLifetime(t *testing.T) {
	var table Table
	a := table.Open(2001, 443, false)
	b := table.Open(2002, 3478, true)
	c := table.Open(2002, 19302, true)
	a.Upload(7)
	a.Download(23)
	b.Upload(10)
	b.Download(25)
	c.Upload(11)
	c.Download(26)
	h, rows, err := sample(t, &table, false)
	if err != nil || h.Active != 3 || h.Up != 28 || h.Down != 74 || len(rows) != 0 {
		t.Fatal(h, rows, err)
	}
	a.Close()
	h, rows, err = sample(t, &table, true)
	if err != nil || h.Active != 2 || h.Up != 28 || h.Down != 74 || len(rows) != 2 {
		t.Fatal(h, rows, err)
	}
	seen := map[uint16]Record{}
	for _, r := range rows {
		seen[r.Remote] = r
	}
	if seen[3478] != (Record{2, 10, 25, 2002, 3478, true}) || seen[19302] != (Record{3, 11, 26, 2002, 19302, true}) {
		t.Fatal(seen)
	}
	b.Close()
	c.Close()
	h, rows, err = sample(t, &table, true)
	if err != nil || h.Active != 0 || h.Up != 28 || h.Down != 74 || len(rows) != 0 {
		t.Fatal(h, rows, err)
	}
}

func TestConcurrentSnapshots(t *testing.T) {
	var table Table
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			f := table.Open(5000, 443, false)
			defer f.Close()
			for range 1000 {
				f.Upload(1)
				f.Download(2)
			}
		})
	}
	for range 64 {
		h, rows := table.snapshot(true)
		if int(h.Active) != len(rows) {
			t.Fatal(h)
		}
	}
	wg.Wait()
	h, _ := table.snapshot(false)
	if h.Active != 0 || h.Up != 32000 || h.Down != 64000 {
		t.Fatal(h)
	}
}

func TestSameSocketDistinctPeers(t *testing.T) {
	var table Table
	a := table.Open(51000, 443, true)
	b := table.Open(51000, 443, true)
	a.Upload(7)
	b.Download(10)
	_, rows, err := sample(t, &table, true)
	if err != nil || len(rows) != 2 || rows[0].ID == rows[1].ID {
		t.Fatal(rows, err)
	}
	a.Close()
	c := table.Open(51000, 443, true)
	a.Close()
	h, rows, err := sample(t, &table, true)
	if err != nil || h.Active != 2 || c.id == a.id {
		t.Fatal(h, rows, err)
	}
	for _, r := range rows {
		if r.ID == a.id || (r.ID == b.id && r.Down != 10) {
			t.Fatal(r)
		}
	}
	b.Close()
	c.Close()
}

func TestBoundedSnapshots(t *testing.T) {
	var table Table
	for range maxFlows + 1 {
		table.Open(2000, 443, false).Download(1)
	}
	if _, _, err := sample(t, &table, true); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	if h, rows, err := sample(t, &table, false); err != nil || h.Down != maxFlows+1 || len(rows) != 0 {
		t.Fatal(h, rows, err)
	}
	if err := table.Serve(bytes.NewReader([]byte{9}), io.Discard); err == nil {
		t.Fatal("accepted unknown request")
	}
	for _, bad := range [][]byte{{1}, bytes.Repeat([]byte{9}, 64)} {
		if _, _, err := Read(bytes.NewReader(bad), io.Discard, true); err == nil {
			t.Fatal("accepted malformed reply")
		}
	}
}
