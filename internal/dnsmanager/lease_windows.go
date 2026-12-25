package dnsmanager

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/windows"
)

const local = "127.0.0.1"

type rule struct {
	id, owner, name, server string
	invalid                 bool
}
type backend interface {
	effective() ([]rule, error)
	list() ([]rule, error)
	add(name, owner string) error
	remove(id string) error
	flush() error
}

type lease struct {
	patterns bool
	db       backend
	owner    string
	path     string
	// A pending addition has no Windows ID until the next successful read.
	ids map[string]string
	// Existing Windows Update rules are never journaled or removed.
	external map[string]string
	dirty    bool
}

var validName = regexp.MustCompile(`^\.?[a-z0-9-]+(\.[a-z0-9-]+)+$`)

func (l *lease) matches(r rule) bool {
	id, ok := l.ids[r.name]
	return ok && !r.invalid && r.id != "" && r.server == local && r.owner == l.owner && (id == "" || id == r.id)
}

func updateDNS(r rule) bool {
	return !r.invalid && r.owner == "" && r.server == "162.159.36.2" &&
		(r.name == "fe3cr.delivery.mp.microsoft.com" || r.name == "slscr.update.microsoft.com")
}

// Require the same narrow exceptions in both effective and local policy.
// Pin their local IDs before writing anything, including the recovery journal.
func (l *lease) checkPolicy() error {
	rows, err := l.db.effective()
	if err != nil {
		return err
	}
	l.external = make(map[string]string)
	for _, r := range rows {
		_, duplicate := l.external[r.name]
		if !updateDNS(r) || duplicate {
			return fmt.Errorf("existing effective DNS policy")
		}
		l.external[r.name] = ""
	}
	return nil
}

func (l *lease) verify() error {
	rows, err := l.db.list()
	if err != nil {
		return err
	}
	if want := len(l.ids) + len(l.external); len(rows) != want {
		return fmt.Errorf("unexpected NRPT rule count %d (want %d)", len(rows), want)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if id, ok := l.external[r.name]; ok {
			if seen[r.name] || !updateDNS(r) || r.id == "" || (id != "" && id != r.id) {
				return fmt.Errorf("unexpected Windows Update DNS rule")
			}
			seen[r.name] = true
			l.external[r.name] = r.id
			continue
		}
		if !l.matches(r) || seen[r.name] {
			return fmt.Errorf("unexpected or externally edited NRPT rule for %q", r.name)
		}
		seen[r.name] = true
		l.ids[r.name] = r.id
	}
	return nil
}

func (l *lease) update(names []string) error {
	if len(names) > 64 {
		return fmt.Errorf("too many DNS namespaces")
	}
	next := map[string]bool{}
	for _, s := range names {
		if _, conflict := l.external[s]; conflict {
			return fmt.Errorf("DNS namespace already assigned")
		}
		root := l.patterns && len(names) == 1 && s == "."
		if len(s) > 254 || (!root && !validName.MatchString(s)) || next[s] {
			return fmt.Errorf("invalid or duplicate namespace %q", s)
		}
		next[s] = true
	}
	if err := l.verify(); err != nil {
		return err
	}
	for _, s := range names {
		if _, ok := l.ids[s]; !ok {
			l.dirty = true
			l.ids[s] = ""
		}
	}
	if l.dirty {
		if err := l.save(); err != nil {
			return err
		}
	}
	for _, s := range names {
		if l.ids[s] == "" {
			if err := l.db.add(s, l.owner); err != nil {
				return err
			}
		}
	}
	for s, id := range l.ids {
		if !next[s] {
			if err := l.db.remove(id); err != nil {
				return err
			}
			delete(l.ids, s)
		}
	}
	if err := l.verify(); err != nil {
		return err
	}
	if l.dirty {
		if err := l.save(); err != nil {
			return err
		}
	}
	return l.db.flush()
}

func (l *lease) close() error {
	if !l.dirty {
		return nil
	}
	rows, err := l.db.list()
	if err != nil {
		return err
	}
	var result error
	for _, r := range rows {
		if r.owner != l.owner {
			continue
		}
		if !l.matches(r) {
			result = errors.Join(result, fmt.Errorf("leaving modified DNS rule %q", r.id))
			continue
		}
		result = errors.Join(result, l.db.remove(r.id))
	}
	rows, err = l.db.list()
	for _, r := range rows {
		if r.owner == l.owner {
			result = errors.Join(result, fmt.Errorf("DNS rule still present: %s", r.id))
		}
	}
	if err = errors.Join(result, err, l.db.flush()); err != nil {
		return err
	}
	if l.path != "" {
		if err = os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func serve(db backend, owner string, src io.Reader, dst io.Writer, alive func() bool) (err error) {
	return runLease(db, owner, "", src, dst, alive, false)
}
func runLease(db backend, owner, path string, src io.Reader, dst io.Writer, alive func() bool, patterns bool) (err error) {
	l := lease{db: db, owner: owner, path: path, ids: map[string]string{}, patterns: patterns}
	if err = l.checkPolicy(); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.close()) }()
	// A broken stdin pipe and a dead DNS server both end the lease.
	lines := make(chan string)
	stop := make(chan struct{})
	defer close(stop)
	var scanErr error
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(src)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-stop:
				return
			}
		}
		scanErr = scanner.Err()
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if !alive() {
				return fmt.Errorf("DNS service exited")
			}
		case line, ok := <-lines:
			if !ok {
				return scanErr
			}
			var names []string
			if err = json.Unmarshal([]byte(line), &names); err != nil || names == nil {
				return fmt.Errorf("invalid DNS request")
			}
			if !alive() {
				return fmt.Errorf("DNS service unavailable")
			}
			if err = l.update(names); err != nil {
				return err
			}
			if !alive() {
				return fmt.Errorf("DNS service lost")
			}
			if _, err = fmt.Fprintln(dst, "NRPT READY", len(names)); err != nil {
				return err
			}
		}
	}
}

// RunGuest is reachable only from the internal child mode on the lab image.
func RunGuest(patterns bool) error {
	if err := checkGuest(); err != nil {
		return err
	}
	if kind, err := windows.GetFileType(windows.Stdin); err != nil || kind != windows.FILE_TYPE_PIPE {
		return fmt.Errorf("DNS manager requires controller pipe")
	}
	unlock, err := exclusive()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err = os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("DNS journal requires recovery")
	}
	h, err := coreListener()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	alive := func() bool {
		status, e := windows.WaitForSingleObject(h, 0)
		return e == nil && status == uint32(windows.WAIT_TIMEOUT)
	}
	return withProvider(func(db provider) error {
		return runLease(db, ownerPrefix+id.String(), journalPath, os.Stdin, os.Stdout, alive, patterns)
	})
}
