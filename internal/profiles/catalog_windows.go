package profiles

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A source is an atomic snapshot. Manual lists have no refresh URL.
type source struct {
	URL     string
	Servers []Server
	Drafts  map[string]string `json:",omitempty"`
	// Only locally edited subscription rows need their provider identity for the next refresh.
	Originals map[string]Server `json:",omitempty"`
	Schedule  Schedule
}
type catalog struct {
	groups   *groupState
	sources  map[string]source
	selected string
}
type EndpointInfo struct {
	Host, Scheme, Transport string
	Port                    uint16
}
type Entry struct {
	Endpoints                       []EndpointInfo `json:",omitempty"`
	Transport                       string         `json:",omitempty"`
	FinalMask                       bool           `json:",omitempty"`
	Issue                           string
	Group, SourceGroup              string
	Moved, Unsupported, SourceOnly  bool
	ID, Source, Label, Scheme, Host string
	Port                            uint16
	Selected, Subscription          bool
	Schedule                        Schedule
}

const pick = "@selected"

var sourceName = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
var subscriptionName = regexp.MustCompile("^[\\p{L}\\p{M}\\p{N}_.() -]{1,64}$")

func ValidSubscriptionName(name string) bool {
	return strings.TrimSpace(name) == name && subscriptionName.MatchString(name)
}

var errSelected = errors.New("source contains the selected server; choose another server first")
var errMissing = errors.New("no matching server")

func (d db) load() (catalog, error) {
	c := catalog{groups: newGroups(), sources: map[string]source{}}
	size := 0
	err := d.exec("SELECT name, content FROM zakop_catalog_v1", func(key, b []byte) error {
		size += len(b)
		name := string(key)
		if size > 64<<20 || (!ValidSubscriptionName(name) && name != pick && name != groupKey) {
			return errors.New("invalid or oversized catalog")
		}
		plain, e := protect(key, b, false)
		if e != nil {
			return e
		}
		defer clear(plain)
		if name == groupKey {
			if json.Unmarshal(plain, c.groups) != nil || c.groups.Defaults == nil || c.groups.Overrides == nil {
				return ErrGroup
			}
			return nil
		}
		if name == pick {
			c.selected = string(plain)
			return nil
		}
		var src source
		if json.Unmarshal(plain, &src) != nil || (len(src.Servers) == 0 && src.URL == "") {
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
	groups := c.groups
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
	if e = groups.save(d, c); e != nil {
		return e
	}
	e = d.exec("COMMIT", nil)
	return e
}
func (c catalog) find(id string) (Server, error) {
	for _, src := range c.sources {
		for _, s := range src.Servers {
			if s.ID == id && id != "" && s.UnsupportedKey == "" {
				s.Issue = ""
				return s, nil
			}
		}
	}
	return Server{}, errMissing
}

// Lookup resolves saved IDs for local checks without selecting a new server.
// Server credentials stay in the native client.
func Lookup(path string, ids []string) ([]Server, error) {
	c, e := read(path)
	if e != nil {
		return nil, e
	}
	servers := make([]Server, len(ids))
	for i, id := range ids {
		if servers[i], e = c.find(id); e != nil {
			return nil, e
		}
	}
	return servers, nil
}
func Active(path string) (Server, error) {
	c, e := read(path)
	if e != nil {
		return Server{}, e
	}
	return c.find(c.selected)
}

// Resolve the default and rule-specific connections from one catalog snapshot.
// A missing or unsupported entry has no eligible outbound.
func RoutingServers(path string, ids []string) (Server, map[string]Server, error) {
	c, err := read(path)
	if err != nil {
		return Server{}, nil, err
	}
	main, err := c.find(c.selected)
	if err != nil {
		return Server{}, nil, err
	}
	servers := make(map[string]Server, len(ids))
	for _, id := range ids {
		if id == main.ID {
			continue
		}
		if server, err := c.find(id); err == nil {
			servers[id] = identity(server)
		}
	}
	return main, servers, nil
}

func List(path string) ([]Entry, error) {
	list, _, e := ListGroups(path)
	return list, e
}

func ListGroups(path string) ([]Entry, []Group, error) {
	c, e := read(path)
	if e != nil {
		return nil, nil, e
	}
	names := make([]string, 0, len(c.sources))
	for k := range c.sources {
		names = append(names, k)
	}
	slices.Sort(names)
	out := []Entry{}
	for _, name := range names {
		src := c.sources[name]
		if len(src.Servers) == 0 {
			out = append(out, Entry{Source: name, Subscription: true, SourceOnly: true, SourceGroup: c.groups.Defaults[name], Schedule: src.Schedule})
		}
		for _, s := range src.Servers {
			_, moved := c.groups.Overrides[s.ID]
			out = append(out, Entry{ID: s.ID, Issue: s.Issue, Unsupported: s.UnsupportedKey != "", Source: name, Label: s.Label, Scheme: s.Scheme, Host: s.Host, Port: s.Port, Selected: s.ID == c.selected, Subscription: src.URL != "", Schedule: src.Schedule, Group: c.groups.effective(name, s.ID), SourceGroup: c.groups.Defaults[name], Moved: moved})
			out[len(out)-1].Transport = s.Transport
			out[len(out)-1].FinalMask = s.hasMask()
			if s.Pool != nil {
				row := &out[len(out)-1]
				for _, m := range s.Pool.Members {
					row.Endpoints = append(row.Endpoints, EndpointInfo{m.Host, m.Scheme, m.Transport, m.Port})
				}
			}
		}
	}
	return out, c.groups.Items, nil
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
func (c catalog) firstAvailable(skip string) string {
	var first, id string
	for name, src := range c.sources {
		if name == skip || first != "" && name >= first {
			continue
		}
		for _, s := range src.Servers {
			if s.UnsupportedKey == "" {
				first, id = name, s.ID
				break
			}
		}
	}
	return id
}

func (d db) selectRemaining(c catalog, skip string) error {
	if next := c.firstAvailable(skip); next != "" {
		return d.put(pick, []byte(next))
	}
	return d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(pick))
}
func Remove(path, name string) error {
	return write(path, func(d db, c catalog) error {
		src, ok := c.sources[name]
		if !ok {
			return errors.New("unknown source")
		}
		if c.selected != "" && slices.ContainsFunc(src.Servers, func(s Server) bool { return s.ID == c.selected }) {
			if err := d.selectRemaining(c, name); err != nil {
				return err
			}
		}
		return d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(name))
	})
}

// Some Reality subscriptions rotate SNI and short ID on each download.
// Keep the local ID only for a one-to-one match in the same subscription.
// The entire new connection, including both rotated values, is used as supplied.
func realityKey(s Server) Server {
	s = identity(s)
	s.SNI, s.ShortID = "", ""
	return s
}
func uniqueReality(servers []Server) map[Server]int {
	indexes := make(map[Server]int)
	for i, s := range servers {
		if s.Scheme != "vless" || s.PublicKey == "" {
			continue
		}
		k := realityKey(s)
		if _, ok := indexes[k]; ok {
			indexes[k] = -1
		} else {
			indexes[k] = i
		}
	}
	return indexes
}

func replace(path, name, address string, data []byte, update *subscriptionUpdate) error {
	if !ValidSubscriptionName(name) || (address == "" && !sourceName.MatchString(name)) {
		return errors.New("invalid source name")
	}
	drafts := map[string]string{}
	servers, e := parseDrafts(data, address != "", drafts)
	if update != nil && e == nil && len(update.companion) > 0 {
		servers = mergePools(servers, update.companion)
	}
	used := map[string]string{}
	for _, s := range servers {
		if line := drafts[s.UnsupportedKey]; line != "" {
			used[s.UnsupportedKey] = line
		}
	}
	drafts = used
	if e != nil {
		if address != "" {
			return fmt.Errorf("%w: %w", ErrSubscriptionFormat, e)
		}
		return e
	}
	return write(path, func(d db, c catalog) error {
		old, exists := c.sources[name]
		if update != nil && update.expected != nil {
			prev, _ := json.Marshal(old)
			defer clear(prev)
			if !exists || string(prev) != string(update.expected) {
				return errors.New("source changed while downloading")
			}
		}
		if exists && old.URL != address {
			return errors.New("different source already uses that name")
		}
		// Match against the feed, even after a local endpoint or link change.
		for i, s := range old.Servers {
			if original, ok := old.Originals[s.ID]; ok {
				old.Servers[i] = original
			}
		}
		ids := map[Server]string{}
		for _, s := range old.Servers {
			ids[matchKey(s)] = s.ID
		}
		if address != "" && exists {
			// A provider may now supply a usable profile for a formerly
			// unavailable row. Carry over a manual group only for unique names.
			oldNames, newNames := map[string]int{}, map[string]int{}
			for _, s := range old.Servers {
				oldNames[s.Label]++
			}
			for _, s := range servers {
				newNames[s.Label]++
			}
			repaired := map[string]string{}
			for _, s := range old.Servers {
				if s.UnsupportedKey != "" && s.Label != "" && oldNames[s.Label] == 1 && newNames[s.Label] == 1 {
					repaired[s.Label] = s.ID
				}
			}
			for _, s := range servers {
				if id := repaired[s.Label]; id != "" && ids[matchKey(s)] == "" {
					ids[matchKey(s)] = id
				}
			}
			previous := uniqueReality(old.Servers)
			for key, i := range uniqueReality(servers) {
				if j, ok := previous[key]; ok && i >= 0 && j >= 0 {
					ids[matchKey(servers[i])] = old.Servers[j].ID
				}
			}
		}
		for i, s := range servers {
			id := ids[matchKey(s)]
			if id == "" {
				id = hex.EncodeToString(randBytes())
			}
			servers[i].ID = id
		}
		if update != nil && update.group != nil {
			group := *update.group
			if group == SubscriptionGroup && address != "" {
				group = c.groups.forSubscription(name)
			}
			if err := c.groups.assign(name, group); err != nil {
				return err
			}
		}
		schedule := old.Schedule
		if update != nil && address != "" {
			schedule = update.schedule
			schedule.Updated = time.Now().Unix()
			schedule.RetryAfter = 0
			schedule.Failure = ""
		}
		raw, err := json.Marshal(source{URL: address, Servers: servers, Schedule: schedule, Drafts: drafts})
		if err != nil {
			return err
		}
		defer clear(raw)
		if err = d.put(name, raw); err != nil {
			return err
		}
		if c.selected == "" && c.firstAvailable("") == "" {
			for _, s := range servers {
				if s.UnsupportedKey == "" {
					return d.put(pick, []byte(s.ID))
				}
			}
		}
		return nil
	})
}
func randBytes() []byte                          { var b [12]byte; rand.Read(b[:]); return b[:] }
func Import(path, name string, raw []byte) error { return replace(path, name, "", raw, nil) }

func ImportInto(path, name string, raw []byte, group string) error {
	return replace(path, name, "", raw, &subscriptionUpdate{group: &group})
}
func subscriptionClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func Subscribe(ctx context.Context, path, name, address string) error {
	return SubscribeWithSchedule(ctx, path, name, address, false, 0, "")
}
func SubscribeWithSchedule(ctx context.Context, path, name, address string, follow bool, hours int, group string) error {
	if !ValidSubscriptionName(name) || hours < 0 || hours > 8760 {
		return errors.New("invalid subscription settings")
	}
	address = strings.TrimSpace(address)
	u := subscriptionUpdate{group: &group, schedule: Schedule{Follow: follow, Hours: hours}}
	data, e := u.download(ctx, subscriptionClient(), address)
	defer clear(data)
	defer clear(u.companion)
	if e != nil {
		return e
	}
	return replace(path, name, address, data, &u)
}
func Refresh(ctx context.Context, path, name string) error {
	return refresh(ctx, path, name, subscriptionClient())
}
func refresh(ctx context.Context, path, name string, client *http.Client) error {
	return prepareRefresh(ctx, path, name, client, time.Time{})()
}

func (u *subscriptionUpdate) download(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	raw, e := download(ctx, client, address, &u.schedule.ServerHours, &u.schedule.Usage)
	if e != nil {
		return nil, e
	}
	body, _ := linkText(raw)
	for line := range strings.SplitSeq(body, "\n") {
		uLink, err := url.Parse(strings.TrimSpace(line))
		if err == nil && uLink.Hostname() != "" && strings.Trim(uLink.Hostname(), "0123456789") == "" && uLink.Scheme != "" {
			u.companion, _ = downloadAs(ctx, client, address, nil, nil, true)
			break
		}
	}
	return raw, nil
}
