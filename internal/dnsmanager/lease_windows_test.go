package dnsmanager

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

type memoryDB struct {
	rows                            []rule
	policy                          error
	failAt, added, removed, flushes int
}

func (d *memoryDB) noPolicy() error       { return d.policy }
func (d *memoryDB) list() ([]rule, error) { return slices.Clone(d.rows), nil }
func (d *memoryDB) add(name, owner string) error {
	d.added++
	d.rows = append(d.rows, rule{id: fmt.Sprint(d.added), name: name, owner: owner, server: local})
	if d.added == d.failAt {
		return errors.New("lost acknowledgement")
	}
	return nil
}
func (d *memoryDB) remove(id string) error {
	for i, r := range d.rows {
		if r.id == id {
			d.rows = slices.Delete(d.rows, i, i+1)
			d.removed++
			return nil
		}
	}
	return errors.New("missing rule")
}
func (d *memoryDB) flush() error { d.flushes++; return nil }

func TestControllerEOF(t *testing.T) {
	db := &memoryDB{}
	var out strings.Builder
	err := serve(db, "test", strings.NewReader(`["voice.test"]
["voice.test",".games.test"]
[]
["voice.test"]`), &out, func() bool { return true })
	if err != nil || len(db.rows) != 0 || db.added != 3 || db.removed != 3 || db.flushes != 5 || out.String() != "NRPT READY 1\nNRPT READY 2\nNRPT READY 0\nNRPT READY 1\n" {
		t.Fatal(db, out.String(), err)
	}
}
func TestPatternScope(t *testing.T) {
	db := &memoryDB{}
	alive := func() bool { return true }
	if serve(db, "test", strings.NewReader(`["."]`), &strings.Builder{}, alive) == nil {
		t.Fatal("normal guard accepted root")
	}
	if runLease(db, "test", "", strings.NewReader(`[".","x.test"]`), &strings.Builder{}, alive, true) == nil {
		t.Fatal("mixed root")
	}
	if e := runLease(db, "test", "", strings.NewReader(`["."]`), &strings.Builder{}, alive, true); e != nil || len(db.rows) != 0 || db.added != 1 || db.removed != 1 {
		t.Fatal(db, e)
	}
}
func TestRollback(t *testing.T) {
	for _, mode := range []string{"partial", "core lost", "policy", "foreign", "invalid", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			db := &memoryDB{}
			input := `["voice.test","game.test"]`
			switch mode {
			case "partial":
				db.failAt = 2
			case "policy":
				db.policy = errors.New("managed")
			case "foreign":
				db.rows = []rule{{name: "outside.test", owner: "outside"}}
			case "invalid":
				input = `["voice.test","."]`
			case "duplicate":
				input = `["voice.test","voice.test"]`
			}
			start := slices.Clone(db.rows)
			calls := 0
			var out strings.Builder
			err := serve(db, "test", strings.NewReader(input), &out, func() bool { calls++; return calls == 1 || mode != "core lost" })
			if err == nil || out.Len() != 0 || !slices.Equal(start, db.rows) {
				t.Fatal(db, out.String(), err)
			}
			if mode == "partial" || mode == "core lost" {
				if db.removed != 2 {
					t.Fatal(db)
				}
			} else if db.added+db.removed+db.flushes != 0 {
				t.Fatal(db)
			}
		})
	}
}
func TestChangedRuleIsPreserved(t *testing.T) {
	db := &memoryDB{}
	l := lease{db: db, owner: "test", ids: map[string]string{}}
	if err := l.update([]string{"voice.test", "games.test"}); err != nil {
		t.Fatal(err)
	}
	db.rows[0].server = "10.77.0.53"
	if l.update(nil) == nil || l.close() == nil || len(db.rows) != 1 || db.rows[0].server != "10.77.0.53" {
		t.Fatal(db)
	}
}
