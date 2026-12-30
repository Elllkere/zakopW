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
	policies                        []rule
	policy                          error
	failAt, added, removed, flushes int
}

func (d *memoryDB) effective() ([]rule, error) { return d.policies, d.policy }
func (d *memoryDB) list() ([]rule, error)      { return slices.Clone(d.rows), nil }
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

func TestSplitVPNPolicy(t *testing.T) {
	foreign := rule{id: "work", name: ".office.example", server: "10.40.0.53"}
	for _, request := range []string{`[]`, `["media.example"]`, `["."]`} {
		t.Run(request, func(t *testing.T) {
			db := &memoryDB{rows: []rule{foreign}, policies: []rule{foreign}}
			var out strings.Builder
			err := runLease(db, "test", "", strings.NewReader(request), &out, func() bool { return true }, true)
			if err == nil || out.Len() != 0 || db.added+db.removed+db.flushes != 0 || !slices.Equal(db.rows, []rule{foreign}) {
				t.Fatal("unexpected changes with pre-existing split DNS policy", err)
			}
		})
	}
}

func TestWindowsUpdateDNS(t *testing.T) {
	base := []rule{
		{id: "a", name: "fe3cr.delivery.mp.microsoft.com", server: "162.159.36.2"},
		{id: "b", name: "slscr.update.microsoft.com", server: "162.159.36.2"},
	}
	for _, mode := range []string{"root", "single", "rollback", "collision", "wrong server", "suffix", "invalid", "foreign", "missing", "duplicate", "changed id", "comment"} {
		t.Run(mode, func(t *testing.T) {
			db := &memoryDB{rows: slices.Clone(base), policies: slices.Clone(base)}
			input := `["."]`
			success := false
			switch mode {
			case "root":
				success = true
			case "single":
				db.rows, db.policies = db.rows[:1], db.policies[:1]
				input = `["games.test"]`
				success = true
			case "rollback":
				db.failAt = 1
			case "collision":
				input = `["slscr.update.microsoft.com"]`
			case "wrong server":
				db.policies[0].server = "192.0.2.1"
			case "suffix":
				db.policies[0].name = "." + base[0].name
				db.rows[0].name = db.policies[0].name
			case "invalid":
				db.rows[0].invalid = true
			case "foreign":
				db.rows = append(db.rows, rule{name: "other.test"})
			case "missing":
				db.policies = db.policies[:1]
			case "duplicate":
				db.policies[1] = base[0]
			case "comment":
				db.rows[0].owner = "foreign"
			case "changed id":
				l := lease{db: db, owner: "test", ids: map[string]string{}, patterns: true}
				if err := l.checkPolicy(); err != nil {
					t.Fatal(err)
				}
				if err := l.update([]string{"."}); err != nil {
					t.Fatal(err)
				}
				db.rows[0].id = "new"
				if l.update(nil) == nil || l.close() != nil || len(db.rows) != 2 || db.rows[0].id != "new" {
					t.Fatal(db)
				}
				return
			}
			start := slices.Clone(db.rows)
			var out strings.Builder
			err := runLease(db, "test", "", strings.NewReader(input), &out, func() bool { return true }, true)
			if (err == nil) != success || !slices.Equal(start, db.rows) || (out.String() == "NRPT READY 1\n") != success {
				t.Fatal(db, err, out.String())
			}
			want := 0
			if success || mode == "rollback" {
				want = 1
			}
			if db.added != want || db.removed != want {
				t.Fatal(db)
			}
		})
	}
}
