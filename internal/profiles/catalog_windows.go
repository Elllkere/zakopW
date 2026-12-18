package profiles

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A source is an atomic snapshot. Manual lists have no refresh URL.
type source struct {
	URL     string
	Servers []Server
}
type catalog struct {
	sources  map[string]source
	selected string
}
type Entry struct {
	ID, Source, Label, Scheme, Host string
	Port                            uint16
	Selected, Subscription          bool
}

const pick = "@selected"

var sourceName = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
var errSelected = errors.New("source contains the selected server; choose another server first")
var errMissing = errors.New("no matching server")

func (d db) load() (catalog, error) {
	c := catalog{sources: map[string]source{}}
	size := 0
	err := d.exec("SELECT name, content FROM zakop_catalog_v1", func(key, b []byte) error {
		size += len(b)
		name := string(key)
		if size > 64<<20 || (!sourceName.MatchString(name) && name != pick) {
			return errors.New("invalid or oversized catalog")
		}
		plain, e := protect(key, b, false)
		if e != nil {
			return e
		}
		defer clear(plain)
		if name == pick {
			c.selected = string(plain)
			return nil
		}
		var src source
		if json.Unmarshal(plain, &src) != nil || len(src.Servers) == 0 {
			return errors.New("invalid source snapshot")
		}
		c.sources[name] = src
		return nil
	})
	return c, err
}

func read(path string) (catalog, error) {
	d, e := open(path, false)
	if e != nil {
		return catalog{}, e
	}
	defer d.close()
	return d.load()
}
func (d db) put(name string, plain []byte) error {
	if len(plain) > 15<<20 {
		return errors.New("snapshot too large")
	}
	encrypted, e := protect([]byte(name), plain, true)
	if e != nil {
		return e
	}
	return d.exec("INSERT OR REPLACE INTO zakop_catalog_v1(name,content) VALUES (?,?)", nil, []byte(name), encrypted)
}
func write(path string, fn func(db, catalog) error) error {
	d, e := open(path, true)
	if e != nil {
		return e
	}
	defer d.close()
	if e = d.exec("BEGIN IMMEDIATE", nil); e != nil {
		return e
	}
	defer func() {
		if e != nil {
			_ = d.exec("ROLLBACK", nil)
		}
	}()
	if e = d.exec("CREATE TABLE IF NOT EXISTS zakop_catalog_v1(name BLOB PRIMARY KEY,content BLOB NOT NULL)", nil); e != nil {
		return e
	}
	c, e := d.load()
	if e != nil {
		return e
	}
	if e = fn(d, c); e != nil {
		return e
	}
	// Check the resulting size and selection before committing.
	c, e = d.load()
	if e != nil {
		return e
	}
	if c.selected != "" {
		if _, e = c.find(c.selected); e != nil {
			return errSelected
		}
	}
	e = d.exec("COMMIT", nil)
	return e
}
func (c catalog) find(id string) (Server, error) {
	for _, src := range c.sources {
		for _, s := range src.Servers {
			if s.ID == id && id != "" {
				return s, nil
			}
		}
	}
	return Server{}, errMissing
}
func Active(path string) (Server, error) {
	c, e := read(path)
	if e != nil {
		return Server{}, e
	}
	return c.find(c.selected)
}
func List(path string) ([]Entry, error) {
	c, e := read(path)
	if e != nil {
		return nil, e
	}
	names := make([]string, 0, len(c.sources))
	for k := range c.sources {
		names = append(names, k)
	}
	slices.Sort(names)
	out := []Entry{}
	for _, name := range names {
		src := c.sources[name]
		for _, s := range src.Servers {
			out = append(out, Entry{s.ID, name, s.Label, s.Scheme, s.Host, s.Port, s.ID == c.selected, src.URL != ""})
		}
	}
	return out, nil
}
func Select(path, id string) error {
	return write(path, func(d db, c catalog) error {
		if id == "none" {
			return d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(pick))
		}
		if _, e := c.find(id); e != nil {
			return e
		}
		return d.put(pick, []byte(id))
	})
}
func Remove(path, name string) error {
	return write(path, func(d db, c catalog) error {
		if _, ok := c.sources[name]; !ok {
			return errors.New("unknown source")
		}
		return d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(name))
	})
}

func replace(path, name, address string, data []byte, expected []byte) error {
	if !sourceName.MatchString(name) {
		return errors.New("invalid source name")
	}
	servers, e := Parse(data)
	if e != nil {
		return e
	}
	return write(path, func(d db, c catalog) error {
		old, exists := c.sources[name]
		if expected != nil {
			prev, _ := json.Marshal(old)
			if !exists || string(prev) != string(expected) {
				return errors.New("source changed while downloading")
			}
		}
		if exists && old.URL != address {
			return errors.New("different source already uses that name")
		}
		ids := map[Server]string{}
		for _, s := range old.Servers {
			ids[identity(s)] = s.ID
		}
		for i, s := range servers {
			id := ids[identity(s)]
			if id == "" {
				id = hex.EncodeToString(randBytes())
			}
			servers[i].ID = id
		}
		raw, err := json.Marshal(source{address, servers})
		if err != nil {
			return err
		}
		defer clear(raw)
		if err = d.put(name, raw); err != nil {
			return err
		}
		if c.selected == "" && len(c.sources) == 0 {
			return d.put(pick, []byte(servers[0].ID))
		}
		return nil
	})
}
func randBytes() []byte                          { var b [12]byte; rand.Read(b[:]); return b[:] }
func Import(path, name string, raw []byte) error { return replace(path, name, "", raw, nil) }

func subscriptionClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func Subscribe(ctx context.Context, path, name, address string) error {
	if !sourceName.MatchString(name) {
		return errors.New("invalid source name")
	}
	address = strings.TrimSpace(address)
	data, e := fetch(ctx, subscriptionClient(), address)
	if e != nil {
		return e
	}
	return replace(path, name, address, data, nil)
}
func Refresh(ctx context.Context, path, name string) error {
	return refresh(ctx, path, name, subscriptionClient())
}
func refresh(ctx context.Context, path, name string, client *http.Client) error {
	c, e := read(path)
	if e != nil {
		return e
	}
	old := c.sources[name]
	if old.URL == "" {
		return errors.New("no such subscription")
	}
	expected, _ := json.Marshal(old)
	raw, e := fetch(ctx, client, old.URL)
	if e != nil {
		return e
	}
	return replace(path, name, old.URL, raw, expected)
}
