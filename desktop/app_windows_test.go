package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

func init() {
	if !desk.Guest() {
		desk.DisableControl()
		return
	}
	if _, err := os.Stat(`C:\Lab\guest.marker`); err != nil {
		desk.DisableControl()
	}
}

func TestGlobalBypassStorage(t *testing.T) {
	a := &App{ctx: t.Context(), root: t.TempDir()}
	settings := policy.GlobalBypass{RussiaDisabled: true, Rules: Rules{{Name: "one", Action: "direct", Domains: []string{"domain:example.org"}}}}
	if err := a.SetGlobalBypass(settings); err != nil {
		t.Fatal(err)
	}
	if err := a.Save(Rules{{Action: "block", Domains: []string{"test"}}}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMode("global"); err != nil {
		t.Fatal(err)
	}
	f, err := a.settingsFile("ru", false, false)
	if err != nil || f.GlobalBypass == nil || !f.GlobalBypass.RussiaDisabled || len(f.GlobalBypass.Rules) != 1 || len(f.Rules) != 1 {
		t.Fatal("lost rules", err)
	}
	if err := a.SetGlobalBypass(policy.GlobalBypass{}); err != nil {
		t.Fatal(err)
	}
	if err := a.ApplySettings(f, false); err != nil {
		t.Fatal(err)
	}
	cfg, err := desk.ReadRouting(desk.Rules(a.root))
	if err != nil || !cfg.GlobalBypass.RussiaDisabled || len(cfg.GlobalBypass.Rules) != 1 || cfg.Rules[0].Action != "block" {
		t.Fatal("import", err)
	}
	cfg.GlobalBypass.RussiaDisabled = false
	if err := a.SetGlobalBypass(cfg.GlobalBypass); err != nil {
		t.Fatal(err)
	}
	f, err = a.settingsFile("ru", false, false)
	file, readErr := os.ReadFile(desk.Rules(a.root))
	export, marshalErr := json.Marshal(f)
	if err != nil || readErr != nil || marshalErr != nil {
		t.Fatal("read settings")
	}
	for _, domain := range policy.RussiaDomains() {
		if strings.Contains(string(file), domain) || strings.Contains(string(export), domain) {
			t.Fatal("stored a stale copy")
		}
	}
	activation := desk.Activation{Mode: "global"}
	activation.SetGlobalBypass(*f.GlobalBypass)
	if strings.Join(activation.RussiaDomains, ",") != strings.Join(policy.RussiaDomains(), ",") {
		t.Fatal("missing desktop list")
	}
}

func TestHostControllerIsolation(t *testing.T) {
	if desk.Guest() {
		t.Skip("guest integration tests use the lab controller")
	}
	if !desk.ControlDisabled() || desk.CanControl() {
		t.Fatal("host test process must not access the network controller")
	}
	a := &App{ctx: t.Context(), root: t.TempDir()}
	if a.NetworkService() == "installed" || a.CheckUpdate(false).Status != "unavailable" || a.CheckUpdate(true).Status != "unavailable" {
		t.Fatal("host integration exposed to a test")
	}
	if _, err := a.CheckConnection("unused", "https"); err == nil {
		t.Fatal("host core available to a test")
	}
	if report, err := a.DiagnoseNetwork(); err == nil || report != (NetworkReport{}) {
		t.Fatal("host diagnostics available to a test")
	}
	if state, err := desk.Send("status"); state != desk.Offline || err == nil {
		t.Fatal("service dispatch was not disabled")
	}
}

func TestLegacyDesktopRules(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	const old = `{"mode":"selective","resolver":"10.0.2.3","processes":["C:\\Test\\App.exe"],"domains":[".example.org"],"prefixes":["203.0.113.1"]}`
	path := desk.Rules(a.root)
	if e := os.WriteFile(path, []byte(old), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := a.rules()
	if e != nil || len(r) != 1 || r[0].Action != "proxy" || len(r[0].Domains) != 1 || len(r[0].Processes) != 1 || len(r[0].Prefixes) != 1 {
		t.Fatal(r, e)
	}
	if b, _ := os.ReadFile(path); string(b) != old {
		t.Fatal("read changed legacy file")
	}
	if e = a.store(r); e != nil {
		t.Fatal(e)
	}
	if e = a.store(Rules{}); e != nil {
		t.Fatal(e)
	}
	p, e := policy.ReadWithResolver(path, netip.MustParseAddrPort("10.0.2.2:443"), policy.Object{}, netip.MustParseAddr("10.0.3.3"))
	if e != nil || !p.WFP() || p.Rules == nil || len(p.Routes) != 0 {
		t.Fatal(p, e)
	}
}
func TestImmediateRuleSave(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	r := Rules{{Name: "First", Action: "proxy", Domains: []string{"discord"}}, {Name: "Second", Action: "block", Domains: []string{"equal:blocked.example"}}}
	if err := a.Save(r); err != nil {
		t.Fatal(err)
	}
	if err := a.Save(Rules{r[1], r[0]}); err != nil {
		t.Fatal(err)
	}
	if err := a.Save(Rules{{Action: "block"}}); err == nil {
		t.Fatal("empty condition saved")
	}
	again := App{root: a.root, ctx: t.Context()}
	items, err := again.rules()
	if err != nil || len(items) != 2 || items[0].Name != "Second" || a.Revision() != 2 {
		t.Fatal("invalid save changed priority")
	}
	if err := a.Save(Rules{}); err != nil {
		t.Fatal(err)
	}
	if items, err := again.rules(); err != nil || len(items) != 0 {
		t.Fatal("last rule not removed")
	}
}
func TestDesktopStorage(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	r, e := a.rules()
	if e != nil || r == nil {
		t.Fatal(r, e)
	}
	if e = a.Catalog("import", "Test", "socks5://example:hidden-value@203.0.113.1:1080#Example"); e != nil {
		t.Fatal(e)
	}
	if e = a.Catalog("import", "Test", "socks5://203.0.113.2:1080#Replacement"); e == nil {
		t.Fatal("overwritten source")
	}
	list, e := a.entries()
	if e != nil || len(list) != 1 || !list[0].Selected {
		t.Fatal(e)
	}
	b, _ := json.Marshal(list)
	if strings.Contains(string(b), "hidden-value") {
		t.Fatal("credential exposed")
	}
	r = Rules{{Name: "Example", Action: "proxy", Domains: []string{".example.org"}, Processes: []string{}, Prefixes: []string{}}}
	if e = a.store(r); e != nil {
		t.Fatal(e)
	}
	file := desk.Rules(a.root)
	if raw, err := os.ReadFile(file); err != nil || strings.Contains(string(raw), `"resolver"`) {
		t.Fatal("desktop rules pinned a network DNS address", err)
	}
	p, e := policy.ReadWithResolver(file, netip.MustParseAddrPort("203.0.113.1:1080"), policy.Object{}, netip.MustParseAddr("10.0.3.3"))
	if e != nil || !p.WFP() || len(p.Suffix) != 1 {
		t.Fatal("empty EXE list must keep WFP available", e)
	}
	r[0].Prefixes = []string{"203.0.113.0/24"}
	if a.store(r) == nil {
		t.Fatal("recursive capture accepted")
	}
	r[0].Prefixes = []string{}
	r[0].Processes = []string{"bad/path.exe"}
	if a.store(r) == nil {
		t.Fatal("unsafe process path")
	}
	r, e = a.rules()
	if e != nil || len(r[0].Processes) != 0 || len(r[0].Prefixes) != 0 {
		t.Fatal("invalid edit committed")
	}
	r[0].Processes = []string{"C:\\Apps\\Пример.exe"}
	if e = a.store(r); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(file); e != nil {
		t.Fatal(e)
	}
}

func TestAdvancedModeBindings(t *testing.T) {
	const id = "0123456789abcdef01234567"
	root := t.TempDir()
	a := &App{root: root, ctx: t.Context()}
	if err := a.Save(Rules{
		{Action: "proxy", Connection: id, Domains: []string{"example"}},
		{Action: "proxy", Connection: "0123456789abcdef01234568", Disabled: true, Domains: []string{"inactive"}},
		{Action: "direct", Processes: []string{"direct.exe"}},
		{Action: "block", Domains: []string{"blocked"}},
	}); err != nil {
		t.Fatal(err)
	}
	check := func(advanced, active bool) {
		t.Helper()
		fresh := &App{root: root, ctx: t.Context()}
		s, err := fresh.Load()
		if err != nil || s.AdvancedMode != advanced || len(s.Rules) != 4 || s.Rules[0].Connection != id {
			t.Fatal("lost switch or saved bindings", err)
		}
		ids, err := fresh.ruleConnections()
		if err != nil || (active && (len(ids) != 1 || ids[0] != id)) || (!active && len(ids) != 0) {
			t.Fatal("unexpected active bindings", err)
		}
		r := policy.RoutingRules(s.Rules, s.AdvancedMode)
		if len(r) != 3 || (r[0].Connection == id) != advanced || r[1].Action != "direct" || r[2].Action != "block" {
			t.Fatal("incorrect routing projection")
		}
	}
	check(false, false)
	for _, enabled := range []bool{true, false, true} {
		if err := a.SetAdvancedMode(enabled); err != nil {
			t.Fatal(err)
		}
		check(enabled, enabled)
	}
	if err := a.SetMode("global"); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	if err := a.SetMode("selective"); err != nil {
		t.Fatal(err)
	}
	check(true, true)
}

func TestStoredRoutingMode(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	var opts routing
	if _, err := a.readRules(&opts); err != nil || opts.Mode != "selective" {
		t.Fatal(opts, err)
	}
	r := Rules{{Name: "Keep", Action: "proxy", Domains: []string{"discord"}}}
	if err := a.storeProfile(routing{Mode: "global"}, r); err != nil {
		t.Fatal(err)
	}
	if a.storeProfile(routing{Mode: "typo"}, Rules{}) == nil {
		t.Fatal("invalid mode persisted")
	}
	got, err := a.readRules(&opts)
	if err != nil || opts.Mode != "global" || len(got) != 1 || got[0].Name != "Keep" {
		t.Fatal(opts, got, err)
	}
	p, err := policy.ReadWithResolver(desk.Rules(a.root), netip.MustParseAddrPort("203.0.113.1:1080"), policy.Object{}, netip.MustParseAddr("10.0.2.3"))
	if err != nil || p.WFP() || p.Mode != "global" || len(p.Rules) > 0 {
		t.Fatal(p, err)
	}
	if err = a.storeProfile(routing{Mode: "selective"}, got); err != nil {
		t.Fatal(err)
	}
	if got, err = a.readRules(&opts); err != nil || opts.Mode != "selective" || got[0].Domains[0] != "discord" {
		t.Fatal(opts, got, err)
	}
}

func TestLANProxySettings(t *testing.T) {
	a := &App{root: t.TempDir(), ctx: t.Context()}
	if s, err := a.Load(); err != nil || s.LAN.Enabled {
		t.Fatal("LAN enabled by default", err)
	}
	lan := policy.LANProxy{Enabled: true, Address: "172.20.16.1", Port: 10808}
	if err := a.SetLAN(lan); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMode("global"); err != nil {
		t.Fatal(err)
	}
	file, err := a.settingsFile("ru", false, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(file)
	if err != nil || strings.Contains(string(raw), lan.Address) || strings.Contains(string(raw), `"lan"`) {
		t.Fatal("export included local listener")
	}
	file.Mode = "selective"
	if err := a.ApplySettings(file, false); err != nil {
		t.Fatal(err)
	}
	bad := lan
	bad.Address = "203.0.113.1"
	if a.SetLAN(bad) == nil {
		t.Fatal("public address accepted")
	}
	fresh := &App{root: a.root, ctx: t.Context()}
	if s, err := fresh.Load(); err != nil || s.LAN != lan || s.Mode != "selective" {
		t.Fatal("LAN lost on reload", err)
	}
	lan.Enabled = false
	if err := fresh.SetLAN(lan); err != nil {
		t.Fatal(err)
	}
	if s, err := a.Load(); err != nil || s.LAN != lan || s.LAN.Active() != (policy.LANProxy{}) {
		t.Fatal("disabled listener", err)
	}
}

func TestSharedDNS(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	r := Rules{{Name: "Keep", Action: "proxy", Domains: []string{"discord"}}}
	if err := a.store(r); err != nil {
		t.Fatal(err)
	}
	settings := policy.DNSSettings{Protocol: "tls", Provider: "google", Route: "proxy", Fallback: true}
	if err := a.SetDNS(settings); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDNS(policy.DNSSettings{Protocol: "unknown"}); err == nil {
		t.Fatal("invalid setting")
	}
	for _, mode := range []string{"global", "selective"} {
		if err := a.SetMode(mode); err != nil {
			t.Fatal(err)
		}
		if err := a.Save(r); err != nil {
			t.Fatal(err)
		}
		fresh := App{root: a.root, ctx: t.Context()}
		snap, err := fresh.Load()
		if err != nil || snap.Mode != mode || !snap.DNS.Equal(settings) || len(snap.Rules) != 1 || snap.Rules[0].Name != "Keep" {
			t.Fatal(snap, err)
		}
	}
	if err := a.SetDNS(policy.DNSSettings{}); err != nil {
		t.Fatal(err)
	}
	snap, err := a.Load()
	if err != nil || !snap.DNS.Equal(policy.DNSSettings{}) {
		t.Fatal(snap, err)
	}
}

func TestPrivateDNSList(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	settings := policy.DNSSettings{Protocol: "https", Route: "proxy", Provider: "custom:Home", Custom: []policy.DNSProvider{
		{Name: "Home", Protocol: "https", Address: "https://dns.example.test/personal-route"},
		{Name: "Office", Protocol: "udp", Address: "10.10.0.4"},
	}}
	if err := a.SetDNS(settings); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMode("global"); err != nil {
		t.Fatal(err)
	}
	if err := a.Save(Rules{{Name: "Keep", Action: "proxy", Domains: []string{"discord"}}}); err != nil {
		t.Fatal(err)
	}
	path := desk.Rules(a.root)
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "dns_protected") {
		t.Fatal("missing protected DNS settings", err)
	}
	for _, value := range []string{"Home", "Office", "personal-route", "dns.example.test", "10.10.0.4"} {
		if strings.Contains(string(raw), value) {
			t.Fatal("DNS entry stored in plaintext")
		}
	}
	fresh := App{root: a.root, ctx: t.Context()}
	snap, err := fresh.Load()
	if err != nil || !snap.DNS.Equal(settings) || snap.Mode != "global" || len(snap.Rules) != 1 {
		t.Fatal("profile read failed", err)
	}
	active := snap.DNS.Active()
	if len(active.Custom) != 1 || active.Custom[0].Name != "Home" {
		t.Fatal("inactive entry in activation")
	}
	invalid := settings
	invalid.Provider = "custom:missing"
	if err := fresh.SetDNS(invalid); err == nil {
		t.Fatal("unknown provider saved")
	}
	if after, _ := os.ReadFile(path); string(after) != string(raw) {
		t.Fatal("invalid setting changed disk")
	}
	var stored map[string]any
	if err = json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	stored["dns_protected"] = "AQID"
	data, _ := json.Marshal(stored)
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.Load(); err == nil {
		t.Fatal("silently reverted corrupt DNS to defaults")
	}
}
