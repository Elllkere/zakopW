package profiles

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"reflect"
	"strings"
)

var ErrDuplicate = errors.New("duplicate connection")

type Edit struct {
	Member          int
	ID, Label, Host string
	Port            uint16
	Replacement     string
	Fields          *ConnectionFields
}

// Only this projection is sent to the editor. Credentials require a separate explicit reveal.
// In particular, changing the protocol must never reuse a saved password.
type ConnectionFields struct {
	Host, Extra, QUIC                                             string
	Port                                                          uint16
	RawOnly, HasDraft                                             bool
	Scheme, Transport, Path, WSHost, Mode, ServiceName, Authority string
	SNI, ALPN, Fingerprint, Flow, PublicKey, ShortID, SpiderX     string
	SupportsX25519MLKEM768, Method, Obfs                          string
	Auth                                                          bool
	User, Password, ObfsPassword                                  string
	Fragments                                                     []Fragment
}

func editableRow(s Server, raw string, member int) (Server, error) {
	if s.Pool != nil {
		if member < 0 || member >= len(s.Pool.Members) {
			return Server{}, errMissing
		}
		return s.Pool.Members[member], nil
	}
	if member != 0 {
		return Server{}, errMissing
	}
	if s.UnsupportedKey != "" && (s.Issue == "host" || s.Issue == "placeholder") {
		// Parse all remaining fields strictly. The temporary domain never reaches storage.
		if u, e := url.Parse(raw); e == nil {
			host := u.Hostname()
			u.Host = net.JoinHostPort("repair.invalid", u.Port())
			if seed, e := parseConnection(u.String()); e == nil {
				seed.Host, seed.ID = host, s.ID
				if u.Query().Get("sni") == "" {
					seed.SNI = ""
				}
				return seed, nil
			}
		}
	}
	return s, nil
}

func editorRow(path, id string, member int) (Server, string, error) {
	c, e := read(path)
	if e != nil {
		return Server{}, "", e
	}
	for _, src := range c.sources {
		for _, row := range src.Servers {
			if row.ID == id && id != "" {
				raw := src.Drafts[row.UnsupportedKey]
				seed, e := editableRow(row, raw, member)
				return seed, raw, e
			}
		}
	}
	return Server{}, "", errMissing
}

func RevealForEdit(path, id string, member int, field string) (string, error) {
	s, raw, e := editorRow(path, id, member)
	if e != nil {
		return "", e
	}
	switch field {
	case "User":
		return s.User, nil
	case "Password":
		return s.Password, nil
	case "ObfsPassword":
		return s.ObfsPassword, nil
	case "Draft":
		return raw, nil
	}
	return "", errMissing
}

func FieldsForEdit(path, id string) (ConnectionFields, error) { return MemberFields(path, id, 0) }
func MemberFields(path, id string, member int) (ConnectionFields, error) {
	s, raw, err := editorRow(path, id, member)
	if err != nil {
		return ConnectionFields{}, err
	}
	f := ConnectionFields{
		Host: s.Host, Port: s.Port, RawOnly: s.UnsupportedKey != "", HasDraft: raw != "", Extra: optionJSON(s.Extra), QUIC: s.QUIC.mask(),
		Scheme: s.Scheme, Transport: s.Transport, Path: s.Path, WSHost: s.WSHost,
		Mode: s.Mode, ServiceName: s.ServiceName, Authority: s.Authority,
		SNI: s.SNI, ALPN: s.ALPN, Fingerprint: s.Fingerprint, Flow: s.Flow,
		PublicKey: s.PublicKey, ShortID: s.ShortID, SpiderX: s.SpiderX,
		SupportsX25519MLKEM768: s.SupportsX25519MLKEM768, Method: s.Method,
		Obfs: s.Obfs, Auth: s.Scheme == "socks5" && s.User != "",
		Fragments: []Fragment{},
	}
	for _, layer := range s.Fragments {
		if layer == (Fragment{}) {
			break
		}
		f.Fragments = append(f.Fragments, layer)
	}
	return f, nil
}

func (f ConnectionFields) server(old Server) (Server, error) {
	if f.Scheme == old.Scheme {
		if f.User == "" {
			f.User = old.User
		}
		if f.Password == "" {
			f.Password = old.Password
		}
		if f.Obfs != "" && f.Obfs == old.Obfs && f.ObfsPassword == "" {
			f.ObfsPassword = old.ObfsPassword
		}
	}
	if f.Scheme == "socks5" {
		if !f.Auth {
			f.User, f.Password = "", ""
		} else if f.User == "" || f.Password == "" {
			return Server{}, badLink
		}
	}
	s := Server{
		ID: old.ID, Scheme: f.Scheme, Transport: f.Transport, Path: f.Path, WSHost: f.WSHost,
		SNI: f.SNI, ALPN: f.ALPN, Fingerprint: f.Fingerprint, Flow: f.Flow,
		PublicKey: f.PublicKey, ShortID: f.ShortID, SpiderX: f.SpiderX,
		SupportsX25519MLKEM768: f.SupportsX25519MLKEM768, Method: f.Method,
		Obfs: f.Obfs, User: f.User, Password: f.Password, ObfsPassword: f.ObfsPassword,
	}
	var e error
	if f.Extra != "" {
		if s.Extra, e = parseExtra(f.Extra); e != nil {
			return Server{}, e
		}
	}
	if f.QUIC != "" {
		if s.QUIC, e = parseQUIC(f.QUIC); e != nil {
			return Server{}, e
		}
	}
	s.Mode, s.ServiceName, s.Authority = f.Mode, f.ServiceName, f.Authority
	if len(f.Fragments) > len(s.Fragments) {
		return Server{}, badLink
	}
	for i, layer := range f.Fragments {
		if layer.Lengths == "" {
			return Server{}, badLink
		}
		s.Fragments[i] = layer
	}
	return s, nil
}

func (edit Edit) apply(old Server) (Server, error) {
	var err error
	s := old
	if edit.Replacement != "" {
		s, err = parseConnection(strings.TrimSpace(edit.Replacement))
		s.ID = old.ID
	} else {
		if edit.Fields != nil {
			s, err = edit.Fields.server(old)
			if err != nil {
				return Server{}, err
			}
		}
		s.Host, err = hostname(strings.TrimSpace(edit.Host))
		s.Port = edit.Port
		s.Label = strings.TrimSpace(edit.Label)
		if err == nil && (s.Scheme == "vless" || s.Scheme == "trojan" || s.Scheme == "hysteria2") {
			if s.SNI == "" {
				s.SNI = s.Host
			} else {
				s.SNI, err = hostname(s.SNI)
			}
			if s.Transport == "ws" && s.Path == "" {
				s.Path = "/"
			}
			if s.PublicKey != "" && s.Fingerprint == "" {
				s.Fingerprint = "chrome"
			}
		}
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
	return EditRoutedConnection(path, edit, false)
}

func EditRoutedConnection(path string, edit Edit, pinned bool) (reload bool, restore func() error, err error) {
	err = write(path, func(d db, c catalog) error {
		if edit.ID == "" {
			return errMissing
		}
		for name, src := range c.sources {
			for i, old := range src.Servers {
				if old.ID != edit.ID {
					continue
				}
				seed, e := editableRow(old, src.Drafts[old.UnsupportedKey], edit.Member)
				if e != nil {
					return e
				}
				next, e := edit.apply(seed)
				if e == nil && old.Pool != nil {
					pool := *old.Pool
					pool.Members = append([]Server(nil), pool.Members...)
					pool.Members[edit.Member] = identity(next)
					next = old
					next.Pool = &pool
					if edit.Replacement == "" {
						next.Label = strings.TrimSpace(edit.Label)
					}
				}
				if e != nil {
					return e
				}
				for _, other := range src.Servers {
					if other.ID != old.ID && reflect.DeepEqual(identity(other), identity(next)) {
						return ErrDuplicate
					}
				}
				original, wasEdited := src.Originals[old.ID]
				if src.URL != "" && !wasEdited && !reflect.DeepEqual(identity(next), identity(old)) {
					if src.Originals == nil {
						src.Originals = map[string]Server{}
					}
					src.Originals[old.ID] = old
				}
				src.Servers[i] = next
				selected := c.selected
				reload = (pinned || selected == old.ID) && !reflect.DeepEqual(identity(old), identity(next))
				if reload {
					restore = func() error {
						return write(path, func(d db, c catalog) error {
							current := c.sources[name]
							if current.URL != src.URL || i >= len(current.Servers) || !reflect.DeepEqual(current.Servers[i], next) || c.selected != selected {
								return errMissing
							}
							if wasEdited {
								if !reflect.DeepEqual(current.Originals[old.ID], original) {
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

// EditIssue never reads secrets. Use stand-ins for masked fields and run the
// same canonical validation again with actual credentials on save.
func EditIssue(edit Edit) string {
	if line := strings.TrimSpace(edit.Replacement); line != "" {
		if _, e := parseConnection(line); e == nil {
			return ""
		}
		if s, ok := subscriptionFallback(line); ok {
			return s.Issue
		}
		return "parameters"
	}
	f := edit.Fields
	if f == nil {
		return ""
	}
	if _, e := hostname(strings.TrimSpace(edit.Host)); e != nil {
		return "host"
	}
	if edit.Port == 0 {
		return "port"
	}
	if f.SNI != "" {
		if _, e := hostname(f.SNI); e != nil {
			return "sni"
		}
	}
	if f.Scheme == "vless" && f.User != "" && !uuid.MatchString(f.User) {
		return "uuid"
	}
	if f.Path != "" && !strings.HasPrefix(f.Path, "/") {
		return "path"
	}
	if f.Extra != "" {
		if extra, e := parseExtra(f.Extra); e != nil || (extra.Download.Port != 0 && f.Mode == "stream-one") {
			return "extra"
		}
	}
	if f.QUIC != "" {
		if _, e := parseQUIC(f.QUIC); e != nil {
			return "mask"
		}
	}
	seed := Server{Scheme: f.Scheme}
	switch f.Scheme {
	case "vless":
		seed.User = "00000000-0000-4000-8000-000000000001"
	case "socks5":
		seed.User = "user"
		seed.Password = "pass"
	default:
		seed.Password = "pass"
	}
	if f.Obfs != "" {
		seed.Obfs = f.Obfs
		seed.ObfsPassword = "pass"
	}
	if _, e := edit.apply(seed); e != nil {
		if len(f.Fragments) > 0 {
			return "mask"
		}
		return "parameters"
	}
	return ""
}
