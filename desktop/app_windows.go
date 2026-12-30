package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zakopw/internal/desk"
	"zakopw/internal/driver"
	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
	"zakopw/internal/routes"
)

type App struct {
	releases                                         releaseSchedule
	updating                                         atomic.Bool
	upgradePending                                   bool
	siteChecks                                       atomic.Int32
	diagnosing                                       atomic.Bool
	locating                                         atomic.Bool
	probes                                           probeState
	ctx                                              context.Context
	root                                             string
	mu                                               sync.Mutex
	english, hideOnClose, exiting, allowQuit, wanted atomic.Bool
	recovery                                         recoveryPlan
	tray                                             trayWindow
	pendingRestore                                   func()
	beforeConnect                                    bool
	cancelRefresh                                    context.CancelFunc
	manualRefresh                                    bool
	nextCheck                                        time.Time
	scheduleClock                                    func() time.Time
	revision                                         atomic.Uint32
	waitPhase                                        atomic.Value // localized in the UI, never raw service or network details
}
type Rules []policy.Rule
type routing struct {
	GlobalBypass policy.GlobalBypass `json:"global_bypass,omitzero"`
	AdvancedMode bool                `json:"advanced_mode,omitempty"`
	LAN          policy.LANProxy     `json:"lan,omitzero"`
	Mode         string              `json:"mode"`
	DNS          policy.DNSSettings  `json:"dns,omitzero"`
}
type Snapshot struct {
	RussiaDomains  []string
	GlobalBypass   policy.GlobalBypass
	AdvancedMode   bool
	LAN            policy.LANProxy
	Version        string
	UpgradePending bool
	Edition        string
	DNS            policy.DNSSettings
	Mode           string
	Rules          Rules
	Entries        []profiles.Entry
	Groups         []profiles.Group
	State          string
	Revision       uint32
}

func (a *App) entries() ([]profiles.Entry, error) {
	items, _, err := a.catalogView()
	return items, err
}
func (a *App) catalogView() ([]profiles.Entry, []profiles.Group, error) {
	path := desk.DB(a.root)
	if _, e := os.Stat(path); os.IsNotExist(e) {
		return []profiles.Entry{}, []profiles.Group{}, nil
	}
	list, groups, e := profiles.ListGroups(path)
	if e != nil {
		return nil, nil, errors.New("Не удалось открыть каталог подключений.")
	}
	return list, groups, nil
}
func (a *App) rules() (Rules, error) {
	return a.readRules(nil)
}
func (a *App) readRules(opts *routing) (Rules, error) {
	if opts != nil {
		*opts = routing{Mode: "selective"}
	}
	cfg, e := desk.ReadRouting(desk.Rules(a.root))
	if os.IsNotExist(e) {
		return Rules{}, nil
	}
	if e != nil {
		return nil, e
	}
	if cfg.Mode != "" && cfg.Mode != "selective" && cfg.Mode != "global" {
		return nil, invalidMode
	}
	if opts != nil {
		opts.GlobalBypass = cfg.GlobalBypass
		opts.AdvancedMode = cfg.AdvancedMode
		opts.LAN = cfg.LAN
		opts.DNS = cfg.DNS
		if cfg.Mode != "" {
			opts.Mode = cfg.Mode
		}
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
	a.restoreStartupLocked()
	var s Snapshot
	var e error
	var opts routing
	if s.Rules, e = a.readRules(&opts); e != nil {
		return s, e
	}
	s.Mode, s.DNS, s.LAN = opts.Mode, opts.DNS, opts.LAN
	s.RussiaDomains = policy.RussiaDomains()
	s.GlobalBypass = opts.GlobalBypass
	s.AdvancedMode = opts.AdvancedMode
	if s.Entries, s.Groups, e = a.catalogView(); e != nil {
		return s, e
	}
	switch {
	case layout.Portable:
		s.Edition = "Portable"
	case layout.Pilot:
		s.Edition = "Pilot"
	default:
		s.Edition = "Lab"
	}
	s.Version = appVersion
	s.UpgradePending = a.upgradePending
	s.State = a.Status()
	a.tray.update(s.State, s.Mode)
	s.Revision = a.Revision()
	return s, nil
}
func (a *App) Revision() uint32 { return a.revision.Load() }
func (a *App) WaitPhase() string {
	phase, _ := a.waitPhase.Load().(string)
	return phase
}
func (a *App) Status() string {
	state, _ := desk.Send("status")
	if state != "connected" && a.wanted.Load() {
		return "waiting"
	}
	return state
}
func (a *App) apply(action string, removing map[string]bool) (string, error) {
	var mode string
	state, err := desk.Apply(action, func() (*desk.Activation, error) {
		var opts routing
		r, e := a.readRules(&opts)
		if e != nil {
			return nil, e
		}
		mode = opts.Mode
		for i := range r {
			if opts.AdvancedMode && removing[r[i].Connection] {
				r[i].Action, r[i].Connection = "block", ""
			}
		}
		activation, err := desk.CatalogActivation(desk.DB(a.root), mode, r, opts.AdvancedMode)
		if err != nil {
			return nil, err
		}
		activation.SetGlobalBypass(opts.GlobalBypass)
		activation.LAN, activation.DNS = opts.LAN.Active(), opts.DNS.Active()
		return activation, nil
	})
	if err == nil {
		a.tray.update(state, mode)
	}
	return state, err
}
func (a *App) Control(action string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exiting.Load() {
		return unavailable
	}
	a.cancelScheduled()
	a.beforeConnect = false
	a.waitPhase.Store("")
	var saveError error
	if action == "disconnect" {
		saveError = a.rememberSession(false)
		pending := a.wanted.Swap(false)
		a.recovery = recoveryPlan{}
		if pending && a.Status() == "offline" {
			return saveError
		}
	}
	err := a.controlLocked(action)
	if err != nil && action == "disconnect" && a.Status() == "connected" {
		a.wanted.Store(true)
		_ = a.rememberSession(true)
	}
	if err == nil && action != "disconnect" {
		a.wanted.Store(true)
		a.recovery = recoveryPlan{path: networkPath()}
		return a.rememberSession(true)
	}
	return errors.Join(err, saveError)
}
func (a *App) controlLocked(action string) error {
	return a.controlWithoutLocked(action, nil)
}

func (a *App) controlWithoutLocked(action string, removing map[string]bool) error {
	if action != "connect" && action != "disconnect" && action != "reload" {
		return errors.New("Неизвестная команда.")
	}
	if action == "connect" {
		if state, _ := desk.Send("status"); state == desk.Offline {
			return unavailable
		}
		if _, e := os.Stat(desk.Rules(a.root)); os.IsNotExist(e) {
			if e = a.store(Rules{}); e != nil {
				return e
			}
		}
	}
	state, e := a.apply(action, removing)
	if state == desk.Offline {
		return unavailable
	}
	if e == nil {
		return nil
	}
	return activationFailure{activationMessage(e)}
}

// Only fixed messages from the stage table may enter automatic recovery events.
type activationFailure struct{ error }

func activationMessage(e error) error {
	switch e {
	case desk.ErrUplink:
		return errors.New("Не найден DNS-сервер активного адаптера.")
	case desk.ErrEndpoint:
		return errors.New("Не удалось определить адрес сервера подключения. Проверьте DNS и профиль.")
	case desk.ErrProfile:
		return errors.New("Не удалось подготовить подключение. Проверьте профиль и правила.")
	case desk.ErrApps:
		return errors.New("Не удалось проверить приложения. Проверьте пути к EXE на этом компьютере.")
	case desk.ErrRecovery:
		return errors.New("Не удалось очистить DNS-правила предыдущего сеанса.")
	case desk.ErrAdapterBusy:
		return errors.New("Адаптер с таким именем уже существует. Проверьте сетевые подключения.")
	case desk.ErrCore:
		return errors.New("Не удалось запустить Xray. Проверьте установку Network.")
	case desk.ErrTun:
		return errors.New("Xray не смог подготовить адаптер TUN и маршруты.")
	case desk.ErrWFP:
		return errors.New("Не удалось включить фильтрацию приложений WFP.")
	case desk.ErrLocalDNS:
		return errors.New("Локальный DNS не ответил на проверку. Проверьте доступность 127.0.0.1:53.")
	case desk.ErrDNSRules:
		return errors.New("Не удалось применить правила DNS в Windows.")
	case desk.ErrGlobalDNS:
		return errors.New("DNS через TUN не ответил при запуске глобального режима.")
	case desk.ErrRoutes:
		return errors.New("Не удалось настроить маршруты TUN.")
	case desk.ErrDriverStart:
		return errors.New("Не удалось подготовить драйвер WFP. Проверьте установку Network.")
	case driver.Missing:
		return errors.New("Драйвер WFP не установлен.")
	case driver.Inactive:
		return errors.New("Драйвер WFP остановлен. Проверьте состояние ProtonVPNCallout.")
	case driver.Mismatch:
		return errors.New("Версия или путь драйвера WFP отличаются от проверенных. Подключение отменено.")
	case driver.Unverified:
		return errors.New("Не удалось проверить драйвер WFP. Подключение отменено.")
	}
	return errors.New("Клиент отклонил команду. Проверьте подключение и пути к приложениям.")
}

var unavailable = errors.New("Сетевой клиент недоступен. Проверьте службу zakopW Network.")
var sourcePattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func (a *App) Catalog(action, name, value string) error {
	return a.catalog(action, name, value, "", subscriptionOptions{})
}

func (a *App) ImportInto(name, raw, group string) error {
	return a.catalog("import", name, raw, group, subscriptionOptions{})
}

type subscriptionOptions struct {
	original string
	follow   bool
	hours    int
}

func (a *App) Subscription(name, address, original string, follow bool, hours int, group string) error {
	action := "subscribe"
	if original != "" {
		action = "schedule"
	}
	return a.catalog(action, name, address, group, subscriptionOptions{original, follow, hours})
}

func (a *App) RevealSubscriptionURL(name string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return profiles.SubscriptionURL(desk.DB(a.root), name)
}

func (a *App) catalog(action, name, value, group string, sub subscriptionOptions) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	path := desk.DB(a.root)
	list, e := a.entries()
	if e != nil {
		return e
	}
	if action == "import" || action == "subscribe" {
		if action == "import" && !sourcePattern.MatchString(name) {
			return errors.New("Для имени используйте латиницу, цифры, дефис или подчёркивание.")
		}
		for _, s := range list {
			if strings.EqualFold(s.Source, name) {
				return errors.New("Это имя уже занято.")
			}
		}
	}
	if action == "select" {
		if a.exiting.Load() {
			return unavailable
		}
		state := a.Status()
		if state == "waiting" || (state == "connected" && name == "none") {
			return errors.New("Нельзя снять выбор или сменить сервер во время восстановления.")
		}
		if state == "connected" {
			a.cancelScheduled()
			for _, item := range list {
				if item.Selected && item.ID == name {
					return nil
				}
			}
			return a.switchLocked(name, nil)
		}
	}
	if (action == "subscribe" || action == "schedule") && !profiles.ValidSubscriptionName(name) {
		return errors.New("Проверьте название подписки. Допустимо до 64 символов.")
	}
	if action == "refresh" && (a.manualRefresh || a.exiting.Load()) {
		return errors.New("Дождитесь завершения обновления.")
	}
	a.cancelScheduled()
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	defer cancel()
	switch action {
	case "import":
		e = profiles.ImportInto(path, name, []byte(value), group)
	case "subscribe":
		e = profiles.SubscribeWithSchedule(ctx, path, name, value, sub.follow, sub.hours, group)
	case "schedule":
		e = profiles.EditSubscription(path, sub.original, name, value, sub.follow, sub.hours, group)
	case "refresh":
		// The live session uses its own snapshot. Update only the catalog,
		// allowing tray disconnects and recovery during the HTTPS request.
		a.manualRefresh = true
		a.mu.Unlock()
		commit := profiles.PrepareRefresh(ctx, path, name, time.Time{})
		a.mu.Lock()
		a.manualRefresh = false
		if a.exiting.Load() {
			cancel()
		}
		e = commit()
	case "group":
		e = profiles.EditGroup(path, name, value)
	case "purgeGroup":
		if name == "" {
			return profiles.ErrGroup
		}
		return a.removeMatchingLocked(list, func(row profiles.Entry) bool { return row.Group == name }, func() error { return profiles.RemoveGroup(path, name, true) })
	case "ungroup":
		e = profiles.DeleteGroup(path, name)
	case "move":
		e = profiles.Move(path, name, value)
	case "remove":
		return a.removeLocked(name, list)
	case "select":
		e = profiles.Select(path, name)
	default:
		return errors.New("Неизвестная команда.")
	}
	if e == nil || errors.Is(e, profiles.ErrSubscriptionRateLimit) {
		a.revision.Add(1)
	}
	if errors.Is(e, profiles.ErrSourceTaken) {
		return errors.New("Это имя уже занято.")
	}
	if errors.Is(e, profiles.ErrSubscriptionURL) {
		return errors.New("Укажите корректную HTTPS-ссылку на подписку.")
	}
	if errors.Is(e, profiles.ErrGroup) {
		return errors.New("Проверьте название группы. Оно должно быть уникальным и не длиннее 64 символов.")
	}
	if errors.Is(e, profiles.ErrSubscriptionRateLimit) {
		return errors.New("Сервер подписки ограничил частоту запросов (HTTP 429). Повторите попытку позже.")
	}
	if errors.Is(e, profiles.ErrSubscriptionTLS) {
		return errors.New("Не удалось проверить сертификат подписки. Проверьте дату и время Windows.")
	}
	if errors.Is(e, profiles.ErrSubscriptionTimeout) {
		return errors.New("Сервер подписки не ответил вовремя. Повторите попытку.")
	}
	if errors.Is(e, profiles.ErrSubscriptionFormat) {
		return errors.New("Не удалось прочитать список подключений. Проверьте формат подписки и размер списка.")
	}
	if e != nil {
		return errors.New("Не удалось изменить каталог. Проверьте ссылку и выбор активного подключения.")
	}
	return nil
}

func (a *App) Validate(r Rules) error {
	var opts routing
	if _, e := a.readRules(&opts); e != nil {
		return e
	}
	return a.validateRules(r, opts.DNS)
}

func (a *App) validateRules(r Rules, settings policy.DNSSettings) error {
	if r == nil {
		return errors.New("Неполный список правил.")
	}
	// Offline editing uses a validation placeholder only. The service
	// resolves both endpoints again before activating the policy.
	dns := routes.Uplink().Resolver
	if !dns.IsValid() {
		dns = netip.MustParseAddr("192.0.0.8")
	}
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
	p, e := policy.Compile(policy.Config{DNS: settings, Mode: "selective", Resolver: dns, Server: netip.AddrPortFrom(peer, 443), Rules: r})
	if e != nil {
		return e
	}
	if _, e = p.LiveDNS(); e != nil {
		return errors.New("Превышен лимит доменов или маршрутов.")
	}
	return nil
}
func (a *App) store(r Rules) error { return a.storeProfile(routing{Mode: "selective"}, r) }

var invalidMode = errors.New("Неизвестный режим работы.")

func (a *App) storeProfile(opts routing, r Rules) error {
	if err := opts.GlobalBypass.Validate(netip.MustParseAddrPort("192.0.0.8:443"), netip.MustParseAddr("192.0.0.8")); err != nil {
		return err
	}
	if err := opts.LAN.Validate(); err != nil {
		return err
	}
	if opts.Mode != "global" && opts.Mode != "selective" {
		return invalidMode
	}
	if e := a.validateRules(r, opts.DNS); e != nil {
		return e
	}
	var protected []byte
	if len(opts.DNS.Custom) > 0 {
		blob, e := desk.SealDNS(opts.DNS)
		if e != nil {
			return e
		}
		protected = blob
		opts.DNS = policy.DNSSettings{}
	}
	b, e := json.MarshalIndent(struct {
		routing
		Protected []byte `json:"dns_protected,omitempty"`
		Syntax    string `json:"domain_syntax"`
		Rules     Rules  `json:"rules"`
	}{opts, protected, policy.DomainSyntax, r}, "", "  ")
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
	var opts routing
	if a.exiting.Load() {
		return unavailable
	}
	old, e := a.readRules(&opts)
	if e != nil {
		return e
	}
	return a.commitRouting(opts, old, opts, r, true)
}

func (a *App) Traffic() (desk.Rate, error) { return desk.Traffic() }

func (a *App) SetMode(mode string) error {
	return a.changeRouting(func(opts *routing) { opts.Mode = mode })
}
func (a *App) SetGlobalBypass(settings policy.GlobalBypass) error {
	return a.changeRouting(func(opts *routing) { opts.GlobalBypass = settings })
}
func (a *App) SetAdvancedMode(enabled bool) error {
	return a.changeRouting(func(opts *routing) { opts.AdvancedMode = enabled })
}
func (a *App) ValidateDNS(settings policy.DNSSettings) error { return settings.Validate() }
func (a *App) SetDNS(settings policy.DNSSettings) error {
	return a.changeRouting(func(opts *routing) { opts.DNS = settings })
}
func (a *App) SetLAN(settings policy.LANProxy) error {
	return a.changeRouting(func(opts *routing) { opts.LAN = settings })
}

func (a *App) changeRouting(edit func(*routing)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exiting.Load() {
		return unavailable
	}
	var previous routing
	r, err := a.readRules(&previous)
	if err != nil {
		return err
	}
	opts := previous
	edit(&opts)
	return a.commitRouting(previous, r, opts, r, false)
}

// Called under a.mu. Imports and live changes share the same restart and rollback.
func (a *App) commitRouting(previous routing, old Rules, opts routing, r Rules, rulesChanged bool) error {
	bindingsChanged := opts.AdvancedMode != previous.AdvancedMode
	if !rulesChanged && !bindingsChanged && reflect.DeepEqual(opts.GlobalBypass, previous.GlobalBypass) && opts.Mode == previous.Mode && opts.DNS.Equal(previous.DNS) && opts.LAN == previous.LAN {
		return nil
	}
	activeChanged := (rulesChanged || bindingsChanged) && opts.Mode == "selective" &&
		!reflect.DeepEqual(policy.RoutingRules(old, previous.AdvancedMode), policy.RoutingRules(r, opts.AdvancedMode))
	globalChanged := opts.Mode == "global" && !reflect.DeepEqual(opts.GlobalBypass.Active(), previous.GlobalBypass.Active())
	restart := globalChanged || activeChanged || opts.Mode != previous.Mode ||
		!opts.DNS.Active().Equal(previous.DNS.Active()) || opts.LAN.Active() != previous.LAN.Active()
	connected := restart && a.Status() == "connected"
	if err := a.storeProfile(opts, r); err != nil {
		return err
	}
	if connected {
		if err := a.controlLocked("reload"); err != nil {
			if rollback := a.storeProfile(previous, old); rollback != nil {
				return errors.Join(err, rollback)
			}
			return err
		}
	}
	a.revision.Add(1)
	return nil
}
