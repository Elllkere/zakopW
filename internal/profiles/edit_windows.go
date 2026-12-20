package profiles

import (
	"encoding/json"
	"errors"
	"strings"
)

var ErrDuplicate = errors.New("duplicate connection")

// An empty replacement updates only the public fields. The existing secrets
// never have to be sent back to the editor.
type Edit struct {
	ID, Label, Host string
	Port            uint16
	Replacement     string
}

func (edit Edit) apply(old Server, formats Formats) (Server, error) {
	var err error
	s := old
	if edit.Replacement != "" {
		s, err = formats.parse(strings.TrimSpace(edit.Replacement))
		s.ID = old.ID
	} else {
		s.Host, err = hostname(strings.TrimSpace(edit.Host))
		s.Port = edit.Port
		s.Label = strings.TrimSpace(edit.Label)
	}
	if err != nil || s.Label == "" || len(s.Label) > 512 || !clean(s.Label) || !identity(s).ValidForService() {
		return Server{}, badLink
	}
	return s, nil
}

func storeEdited(d db, name string, src source) error {
	raw, err := json.Marshal(src)
	if err != nil {
		return err
	}
	defer clear(raw)
	return d.put(name, raw)
}

// A subscription edit lasts until the next successful refresh. Keep the ID,
// group and selection stable even if the complete link was replaced.
func EditConnection(path string, edit Edit) (reload bool, restore func() error, err error) {
	return (Formats{}).EditConnection(path, edit)
}
func (formats Formats) EditConnection(path string, edit Edit) (reload bool, restore func() error, err error) {
	err = write(path, func(d db, c catalog) error {
		if edit.ID == "" {
			return errMissing
		}
		for name, src := range c.sources {
			for i, old := range src.Servers {
				if old.ID != edit.ID || old.UnsupportedKey != "" {
					continue
				}
				next, e := edit.apply(old, formats)
				if e != nil {
					return e
				}
				for _, other := range src.Servers {
					if other.ID != old.ID && identity(other) == identity(next) {
						return ErrDuplicate
					}
				}
				original, wasEdited := src.Originals[old.ID]
				if src.URL != "" && !wasEdited && identity(next) != identity(old) {
					if src.Originals == nil {
						src.Originals = map[string]Server{}
					}
					src.Originals[old.ID] = old
				}
				src.Servers[i] = next
				reload = c.selected == old.ID && identity(old) != identity(next)
				if reload {
					restore = func() error {
						return write(path, func(d db, c catalog) error {
							current := c.sources[name]
							if current.URL != src.URL || i >= len(current.Servers) || current.Servers[i] != next || c.selected != old.ID {
								return errMissing
							}
							if wasEdited {
								if current.Originals[old.ID] != original {
									return errMissing
								}
							} else {
								delete(current.Originals, old.ID)
							}
							current.Servers[i] = old
							return storeEdited(d, name, current)
						})
					}
				}
				return storeEdited(d, name, src)
			}
		}
		return errMissing
	})
	return
}
