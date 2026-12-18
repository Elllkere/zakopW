package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"zakopw/internal/desk"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

type App struct {
	ctx  context.Context
	root string
	mu   sync.Mutex
}
type Rules []policy.Rule
type Snapshot struct {
	Rules   Rules
	Entries []profiles.Entry
	State   string
}

func (a *App) entries() ([]profiles.Entry, error) {
	path := desk.DB(a.root)
	if _, e := os.Stat(path); os.IsNotExist(e) {
		return []profiles.Entry{}, nil
	}
	list, e := profiles.List(path)
	if e != nil {
		return nil, errors.New("Не удалось открыть каталог подключений.")
	}
	return list, nil
}
func (a *App) rules() (Rules, error) {
	data, e := os.ReadFile(desk.Rules(a.root))
	if os.IsNotExist(e) {
		return Rules{}, nil
	}
	var cfg policy.Config
	if e != nil || json.Unmarshal(data, &cfg) != nil {
		return nil, errors.New("Не удалось прочитать правила. Проверьте rules.json.")
	}
	if e = cfg.UpgradeDomains(); e != nil {
		return nil, e
	}
	if cfg.Rules != nil {
		for i := range cfg.Rules {
			r := &cfg.Rules[i]
			if r.Action != "proxy" && r.Action != "block" && r.Action != "direct" {
				return nil, errors.New("Неизвестное действие в rules.json.")
			}
			if r.Processes == nil {
				r.Processes = []string{}
			}
			if r.Domains == nil {
				r.Domains = []string{}
			}
			if r.Prefixes == nil {
				r.Prefixes = []string{}
			}
		}
		return cfg.Rules, nil
	}
	if cfg.Processes == nil || cfg.Domains == nil || cfg.Prefixes == nil {
		return nil, errors.New("Неизвестный формат правил.")
	}
	if len(cfg.Apps())+len(cfg.Domains)+len(cfg.Prefixes) == 0 {
		return Rules{}, nil
	}
	return Rules{{Name: "Импортированные правила", Action: "proxy", Processes: cfg.Apps(), Domains: policy.LegacyDomains(cfg.Domains), Prefixes: cfg.Prefixes}}, nil
}
func (a *App) Load() (Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var s Snapshot
	var e error
	if s.Rules, e = a.rules(); e != nil {
		return s, e
	}
	if s.Entries, e = a.entries(); e != nil {
		return s, e
	}
	s.State = a.Status()
	return s, nil
}
func (a *App) Status() string {
	state, _ := desk.Send("status")
	return state
}
func (a *App) Control(action string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if action != "connect" && action != "disconnect" && action != "reload" {
		return errors.New("Неизвестная команда.")
	}
	if action == "connect" {
		if a.Status() == desk.Offline {
			return unavailable
		}
		if _, e := os.Stat(desk.Rules(a.root)); os.IsNotExist(e) {
			if e = a.store(Rules{}); e != nil {
				return e
			}
		}
	}
	state, e := desk.Send(action)
	if state == desk.Offline {
		return unavailable
	}
	if e != nil {
		return errors.New("Клиент отклонил команду. Проверьте подключение и пути к приложениям.")
	}
	return nil
}

var unavailable = errors.New("Сетевой клиент недоступен. Подключение включено только в тестовой VM.")
var sourcePattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func (a *App) Catalog(action, name, value string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	path := desk.DB(a.root)
	list, e := a.entries()
	if e != nil {
		return e
	}
	if action == "import" || action == "subscribe" {
		if !sourcePattern.MatchString(name) {
			return errors.New("Для имени используйте латиницу, цифры, дефис или подчёркивание.")
		}
		for _, s := range list {
			if strings.EqualFold(s.Source, name) {
				return errors.New("Это имя уже занято.")
			}
		}
	}
	if action == "select" && a.Status() == "connected" {
		return errors.New("Перед сменой подключения отключитесь.")
	}
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	defer cancel()
	switch action {
	case "import":
		e = profiles.Import(path, name, []byte(value))
	case "subscribe":
		e = profiles.Subscribe(ctx, path, name, strings.TrimSpace(value))
	case "refresh":
		e = profiles.Refresh(ctx, path, name)
	case "remove":
		e = profiles.Remove(path, name)
	case "select":
		e = profiles.Select(path, name)
	default:
		return errors.New("Неизвестная команда.")
	}
	if e != nil {
		return errors.New("Не удалось изменить каталог. Проверьте ссылку и выбор активного подключения.")
	}
	return nil
}

func (a *App) Validate(r Rules) error {
	if r == nil {
		return errors.New("Неполный список правил.")
	}
	// The guest DNS forwarder is excluded from capture. The actual upstream
	// is pinned and checked again by clientPlan on connect and reload.
	dns := netip.MustParseAddr("10.0.2.3")
	peer := dns
	list, e := a.entries()
	if e != nil {
		return e
	}
	for _, s := range list {
		if s.Selected {
			if addr, e := netip.ParseAddr(s.Host); e == nil {
				peer = addr
			}
		}
	}
	p, e := policy.Compile(policy.Config{Mode: "selective", Resolver: dns, Server: netip.AddrPortFrom(peer, 443), Rules: r})
	if e != nil {
		return e
	}
	if _, e = p.LiveDNS(); e != nil {
		return errors.New("Превышен лимит доменов или маршрутов.")
	}
	return nil
}
func (a *App) store(r Rules) error {
	if e := a.Validate(r); e != nil {
		return e
	}
	b, e := json.MarshalIndent(struct {
		Mode     string `json:"mode"`
		Resolver string `json:"resolver"`
		Syntax   string `json:"domain_syntax"`
		Rules    Rules  `json:"rules"`
	}{"selective", "10.0.2.3", policy.DomainSyntax, r}, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(a.root, "rules-*.tmp")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), desk.Rules(a.root))
}
func (a *App) Save(r Rules) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.Status()
	if e := a.store(r); e != nil {
		return e
	}
	if state == "connected" {
		if _, e := desk.Send("reload"); e != nil {
			return errors.New("Правила записаны, но применить их не удалось. Проверьте подключение и повторите Reload.")
		}
	}
	return nil
}

func (a *App) Traffic() (desk.Rate, error) { return desk.Traffic() }
