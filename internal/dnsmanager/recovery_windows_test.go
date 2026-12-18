package dnsmanager

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestJournalRecovery(t *testing.T) {
	for _, mode := range []string{"confirmed", "pending", "modified", "corrupt", "already-clean"} {
		t.Run(mode, func(t *testing.T) {
			db := &memoryDB{}
			path := filepath.Join(t.TempDir(), "state.json")
			l := lease{path: path, owner: ownerPrefix + "{00000000-0000-0000-0000-000000000001}", db: db, ids: map[string]string{}}
			if mode == "pending" {
				db.failAt = 1
			}
			err := l.update([]string{"voice.test"})
			if (err != nil) != (mode == "pending") {
				t.Fatal(err)
			}
			// Simulate process loss without calling close. A foreign record may
			// have appeared between the crash and the next invocation.
			other := rule{owner: "other", name: "voice.test", server: local, id: "other"}
			if mode == "already-clean" {
				db.rows = nil
			}
			if mode == "modified" {
				db.rows[0].id = "replacement"
			}
			db.rows = append(db.rows, other)
			if mode == "corrupt" {
				if err = os.WriteFile(path, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			r, err := readRecord(path)
			if mode == "corrupt" {
				if err == nil {
					t.Fatal("accepted partial journal")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			err = recoverRecord(db, path, r)
			_, stat := os.Stat(path)
			if mode == "modified" {
				if err == nil || stat != nil || len(db.rows) != 2 || db.removed != 0 {
					t.Fatal(err, stat, db)
				}
				return
			}
			if err != nil || !errors.Is(stat, os.ErrNotExist) || len(db.rows) != 1 || db.rows[0] != other {
				t.Fatal(err, stat, db)
			}
		})
	}
}
