package profiles

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

const groupKey = "@groups"

var ErrGroup = errors.New("invalid or duplicate group")

type Group struct {
	ID, Name, Last string
}

// Group metadata lives in its own DPAPI row. It never enters the activation
// payload. Missing overrides inherit the source default, even on refresh.
type groupState struct {
	Items     []Group
	Defaults  map[string]string
	Overrides map[string]string
}

func newGroups() *groupState {
	return &groupState{Items: []Group{}, Defaults: map[string]string{}, Overrides: map[string]string{}}
}
func (g *groupState) index(id string) int {
	return slices.IndexFunc(g.Items, func(item Group) bool { return item.ID == id })
}
func (g *groupState) effective(source, id string) string {
	if v, ok := g.Overrides[id]; ok {
		return v
	}
	return g.Defaults[source]
}
func (g *groupState) assign(source, group string) error {
	if group == "" {
		delete(g.Defaults, source)
		return nil
	}
	if g.index(group) < 0 {
		return ErrGroup
	}
	g.Defaults[source] = group
	return nil
}

// Reconcile references inside the same transaction that changed the catalog.
func (g *groupState) save(d db, c catalog) error {
	if len(g.Items) == 0 && len(c.groups.Items) == 0 && len(g.Overrides) == 0 && len(c.groups.Overrides) == 0 {
		return nil
	}
	membership := map[string]string{}
	for name, src := range c.sources {
		for _, s := range src.Servers {
			membership[s.ID] = g.effective(name, s.ID)
		}
	}
	for name := range g.Defaults {
		if _, ok := c.sources[name]; !ok {
			delete(g.Defaults, name)
		}
	}
	for id := range g.Overrides {
		if _, ok := membership[id]; !ok {
			delete(g.Overrides, id)
		}
	}
	for i, item := range g.Items {
		if membership[item.Last] != item.ID {
			g.Items[i].Last = ""
		}
		if membership[c.selected] == item.ID {
			g.Items[i].Last = c.selected
		}
	}
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	defer clear(data)
	if err = d.put(groupKey, data); err != nil {
		return err
	}
	return d.exec("SELECT name,content FROM zakop_catalog_v1 WHERE (SELECT SUM(length(content)) FROM zakop_catalog_v1)>67108864 LIMIT 1", func([]byte, []byte) error { return errors.New("oversized catalog") })
}

const SubscriptionGroup = "@subscription"

func (g *groupState) forSubscription(name string) string {
	for _, item := range g.Items {
		if strings.EqualFold(name, item.Name) {
			return item.ID
		}
	}
	id := hex.EncodeToString(randBytes())
	g.Items = append(g.Items, Group{ID: id, Name: name})
	return id
}

func EditGroup(path, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 64 || strings.ContainsAny(name, "\r\n\t\x00") {
		return ErrGroup
	}
	return write(path, func(d db, c catalog) error {
		g := c.groups
		for _, item := range g.Items {
			if item.ID != id && strings.EqualFold(name, item.Name) {
				return ErrGroup
			}
		}
		if id == "" {
			g.Items = append(g.Items, Group{ID: hex.EncodeToString(randBytes()), Name: name})
		} else if i := g.index(id); i >= 0 {
			g.Items[i].Name = name
		} else {
			return ErrGroup
		}
		return nil
	})
}

func DeleteGroup(path, id string) error { return RemoveGroup(path, id, false) }

// Delete effective members before removing the group's defaults. Preserve
// empty subscriptions so the next refresh can repopulate them.
func RemoveGroup(path, id string, members bool) error {
	return write(path, func(d db, c catalog) error {
		g := c.groups
		i := g.index(id)
		if i < 0 {
			return ErrGroup
		}
		if members {
			selectedGone := false
			for name, src := range c.sources {
				before := len(src.Servers)
				src.Servers = slices.DeleteFunc(src.Servers, func(s Server) bool {
					if g.effective(name, s.ID) != id {
						return false
					}
					delete(src.Drafts, s.UnsupportedKey)
					delete(src.Drafts, src.Originals[s.ID].UnsupportedKey)
					delete(src.Originals, s.ID)
					if s.ID == c.selected {
						selectedGone = true
					}
					return true
				})
				if len(src.Servers) == before {
					continue
				}
				if len(src.Servers) == 0 && src.URL == "" {
					if err := d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(name)); err != nil {
						return err
					}
					delete(c.sources, name)
				} else {
					if err := storeEdited(d, name, src); err != nil {
						return err
					}
					c.sources[name] = src
				}
			}
			if selectedGone {
				if err := d.selectRemaining(c, ""); err != nil {
					return err
				}
			}
		}
		g.Items = slices.Delete(g.Items, i, i+1)
		for source, v := range g.Defaults {
			if v == id {
				delete(g.Defaults, source)
			}
		}
		// A manually moved server should become ungrouped, even if its source
		// still supplies a different group.
		for key, v := range g.Overrides {
			if v == id {
				g.Overrides[key] = ""
			}
		}
		return nil
	})
}

func Move(path, id, group string) error {
	return write(path, func(d db, c catalog) error {
		found := false
		for _, src := range c.sources {
			if slices.ContainsFunc(src.Servers, func(s Server) bool { return s.ID == id && id != "" }) {
				found = true
				break
			}
		}
		if !found {
			return errMissing
		}
		g := c.groups
		switch {
		case group == "inherit":
			delete(g.Overrides, id)
		case group == "" || g.index(group) >= 0:
			g.Overrides[id] = group
		default:
			return ErrGroup
		}
		return nil
	})
}

// SelectForReload returns a compensating write for a rejected session change.
// Do not clobber a later selection made by another catalog writer.
func SelectForReload(path, id string) (func() error, error) {
	var previous string
	var last []Group
	err := write(path, func(d db, c catalog) error {
		previous = c.selected
		last = slices.Clone(c.groups.Items)
		if _, e := c.find(id); e != nil {
			return e
		}
		return d.put(pick, []byte(id))
	})
	if err != nil {
		return nil, err
	}
	return func() error {
		return write(path, func(d db, c catalog) error {
			if c.selected != id {
				return errSelected
			}
			for _, item := range last {
				if i := c.groups.index(item.ID); i >= 0 && c.groups.Items[i].Last == id {
					c.groups.Items[i].Last = item.Last
				}
			}
			if previous == "" {
				return d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(pick))
			}
			return d.put(pick, []byte(previous))
		})
	}, nil
}
