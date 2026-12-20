//go:build desktop && production

package main

import (
	"context"
	_ "embed"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"zakopw/internal/desk"
	"zakopw/internal/layout"
	"zakopw/internal/profiles"
)

//go:embed guest-test.js
var scenario string

// Only the test executable binds this bridge. Exchange stage markers with
// the disposable guest harness. No private inputs are written to the log.
type Guest struct {
	url, link, second string
	app               *App
}

func (g *Guest) Restarted() bool {
	_, e := os.Stat("ui-staged")
	return guestServiceTest() && e == nil
}
func (g *Guest) Icon() bool { return g.app.tray.available.Load() }
func (g *Guest) Tray() bool { return g.app.tray.hwnd.Load() != 0 }

// Exercise the command selected by the native menu even when Explorer
// does not display a second user's notification icon.
func (g *Guest) TrayCommand(action string) bool {
	if !guestServiceTest() || !g.Tray() {
		return false
	}
	items := g.app.trayItems()
	if len(items) != 4 || items[3].action != "quit" || items[1].checked == items[2].checked {
		return false
	}
	for _, item := range items {
		if action == item.action && !item.disabled && !item.checked {
			g.app.handleTray(action)
			return true
		}
	}
	return false
}
func (g *Guest) SettingsFixture() (*SettingsFile, error) {
	if !guestServiceTest() {
		return nil, invalidSettings
	}
	f, e := g.app.settingsFile("en", false, false)
	if e != nil {
		return nil, e
	}
	const path = "demo-settings.json"
	if e = g.app.writeSettings(path, f); e != nil {
		return nil, e
	}
	defer os.Remove(path)
	saved, e := readSettings(path)
	return &saved, e
}

func (g *Guest) Wake() bool {
	if !guestServiceTest() || !g.Tray() {
		return false
	}
	ok, _, _ := postMessage.Call(g.app.tray.hwnd.Load(), wmPowerBroadcast, resumeAutomatic, 0)
	return ok != 0
}

func (g *Guest) Service() bool     { return guestServiceTest() }
func (g *Guest) XrayDesktop() bool { return layout.XrayDesktop }
func (g *Guest) ProfileTrial() bool {
	_, err := os.Stat("C:\\Lab\\links.test")
	return layout.XrayDesktop && guestServiceTest() && err == nil
}
func (g *Guest) ProtocolTrial() bool {
	_, err := os.Stat("C:\\Lab\\protocols.test")
	return layout.XrayDesktop && guestServiceTest() && err == nil
}

func (g *Guest) PeerLink(stage string) string {
	if !g.ProtocolTrial() {
		return ""
	}
	if stage == "hy2" {
		return g.second
	}
	token, err := os.ReadFile("C:\\Lab\\peer.token")
	if err != nil {
		return ""
	}
	p := string(token)
	switch stage {
	case "socks":
		return "socks5://trial:" + p + "@10.0.2.15:21441"
	case "ss":
		return "ss://aes-256-gcm:" + p + "@10.0.2.15:21442"
	case "trojan":
		return "trojan://" + p + "@10.0.2.15:21443?security=tls&sni=peer.test"
	case "salamander":
		return "hy2://" + p + "@10.0.2.15:21444?sni=peer.test&obfs=salamander&obfs-password=" + p
	}
	return ""
}

func trialStage(name string) bool {
	switch name {
	case "xhttp", "grpc", "mask", "hy2", "socks", "ss", "trojan", "salamander":
		return true
	}
	return false
}
func (g *Guest) Voice() bool {
	_, err := os.Stat("DiscordSetup.exe")
	return err == nil
}

func (g *Guest) DemoClipboard(clear bool) bool {
	if !guestServiceTest() {
		return false
	}
	text := "socks5://203.0.113.1:1080#Demo\nsocks5://203.0.113.2:1080#Second"
	if clear {
		text = ""
	}
	return runtime.ClipboardSetText(g.app.ctx, text) == nil
}

func (g *Guest) Source(manual bool) string {
	if manual {
		return g.link
	}
	return g.url
}
func (g *Guest) SecondID() string {
	s, e := profiles.Parse([]byte(g.second))
	if e != nil || len(s) != 1 {
		return ""
	}
	list, err := g.app.entries()
	if err != nil {
		return ""
	}
	for _, entry := range list {
		if entry.Scheme == "hysteria2" && entry.Host == s[0].Host && entry.Port == s[0].Port {
			return entry.ID
		}
	}
	return ""
}
func (g *Guest) Mark(stage string) bool {
	for _, suffix := range []string{"", "Global", "Found", "HTTPS"} {
		if trialStage(strings.TrimSuffix(stage, suffix)) || stage == "refreshed" {
			return os.WriteFile("ui-"+stage, nil, 0600) == nil
		}
	}
	for _, name := range strings.Fields("boot settingsFile trayGlobal traySelective trayOff pasted edited subscriptionEdit usage expiry closed before ready shell tray staged login grouped latency httpsVL httpsHY probeFailed alternate restored wake network googleDNS cloudDNS global selectiveBack ru en certificate timeout format other subscription scheduled deferred interval failure-selection failure-rate failure-certificate failure-other failure-timeout failure-format scheduleEdited manual selected saved driver driverDenied connected graph applied direct reload crash offline reconnected stopped finished failure") {
		if stage == name {
			return os.WriteFile("ui-"+name, nil, 0600) == nil
		}
	}
	return false
}
func (g *Guest) Next(stage string) bool {
	if trialStage(strings.TrimSuffix(stage, "Global")) {
		_, err := os.Stat("continue-" + stage)
		return err == nil
	}
	switch stage {
	case "alternate", "restored", "driver", "driverDenied", "wake", "network", "googleDNS", "cloudDNS", "global", "selectiveBack", "connected", "applied", "direct", "reload", "crash", "offline", "reconnected", "stopped":
		_, err := os.Stat("continue-" + stage)
		return err == nil
	}
	return false
}
func (g *Guest) Matches() bool {
	if g.app == nil {
		return false
	}
	current, e := profiles.Active(desk.DB(g.app.root))
	if guestServiceTest() {
		targets, err := profiles.Parse([]byte(g.link))
		if err != nil || len(targets) != 1 {
			return false
		}
		target := targets[0]
		return e == nil && current.Scheme == "vless" && current.PublicKey != "" && current.PublicKey == target.PublicKey && current.User == target.User && current.Host == target.Host && current.Port == target.Port
	}
	target, err := profiles.Active("reality.db")
	return e == nil && err == nil && current.Scheme == "vless" && current.PublicKey != "" && current.PublicKey == target.PublicKey && current.User == target.User && current.Host == target.Host && current.Port == target.Port
}
func guestServiceTest() bool {
	_, e := os.Stat(`C:\Lab\service.test`)
	return e == nil
}

func TestGuestWindow(t *testing.T) {
	host, _ := os.Hostname()
	if !strings.EqualFold(host, "ZAKOPW-LAB") || (os.Getenv("ZAKOPW_GUEST_DESKTOP") != "1" && !guestServiceTest()) {
		t.Skip("guest only")
	}
	dir, _ := os.Getwd()
	if !strings.EqualFold(dir, "C:\\Lab") {
		t.Fatal("lab path")
	}
	if _, err := os.Stat("guest.marker"); err != nil {
		t.Fatal("marker")
	}
	if guestServiceTest() {
		token := windows.GetCurrentProcessToken()
		if token.IsElevated() || os.Chdir("window") != nil {
			t.Fatal("requires ordinary desktop user")
		}
		if e := os.WriteFile("ui-standard", nil, 0600); e != nil {
			t.Fatal("marker access")
		}
	}
	g := &Guest{}
	root, err := desk.Root()
	if err != nil || os.MkdirAll(root, 0700) != nil {
		t.Fatal("root")
	}
	restarting := g.Restarted()
	if _, err := os.Stat(desk.DB(root)); !os.IsNotExist(err) && !restarting {
		t.Fatal("expected new guest profile")
	}
	g.sources(t)
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	if e := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); e != nil {
		t.Fatal(e)
	}
	defer windows.CoUninitialize()
	opts := windowOptions(root)
	opts.StartHidden = true
	g.app = opts.Bind[0].(*App)
	g.app.probes.core = filepath.Join(layout.Legacy, "bin", layout.CoreFile)
	if restarting {
		// Advance only the first scheduling check. Windows time and TLS stay unchanged.
		g.app.scheduleClock = func() time.Time {
			g.app.scheduleClock = nil
			return time.Now().Add(2 * time.Hour)
		}
	}
	opts.Bind = append(opts.Bind, g)
	opts.OnDomReady = func(ctx context.Context) {
		g.Mark("ready")
		if g.app.tray.available.Load() {
			g.Mark("shell")
		}
		runtime.EventsOn(ctx, "guest-done", func(args ...interface{}) { go g.app.exit() })
		runtime.WindowExecJS(ctx, scenario)
	}
	if guestServiceTest() {
		resident(opts, true)
	}
	g.Mark("before")
	if e := wails.Run(opts); e != nil {
		t.Fatal("window")
	}
	if !restarting && g.Restarted() {
		g.Mark("closed")
		return
	}
	if _, err := os.Stat("ui-finished"); err != nil {
		t.Fatal("scenario")
	}
}

// The real desktop window is started hidden. CloseMainWindow only looks for
// visible windows, so check the exact process before posting WM_CLOSE.
func TestCloseInstalledWindow(t *testing.T) {
	if !desk.Guest() || !guestServiceTest() || os.Getenv("ZAKOPW_WINDOW_PID") == "" {
		t.Skip("guest only")
	}
	expected, err := strconv.ParseUint(os.Getenv("ZAKOPW_WINDOW_PID"), 10, 32)
	if err != nil || expected == 0 {
		t.Fatal("missing process")
	}
	win, _, _ := user32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(wide("zakopW"))))
	var pid uint32
	if thread, err := windows.GetWindowThreadProcessId(windows.HWND(win), &pid); err != nil || thread == 0 || uint64(pid) != expected {
		t.Fatal("unexpected window")
	}
	if ok, _, _ := postMessage.Call(win, wmClose, 0, 0); ok == 0 {
		t.Fatal("close failed")
	}
}
func (g *Guest) sources(t *testing.T) {
	for _, drive := range []string{"D:\\", "E:\\", "F:\\"} {
		raw, e := os.ReadFile(filepath.Join(drive, "subscription.txt"))
		if e != nil {
			continue
		}
		for _, line := range strings.Fields(strings.TrimPrefix(string(raw), "\ufeff")) {
			if strings.HasPrefix(line, "https://") && g.url == "" {
				g.url = line
			}
			if (strings.HasPrefix(line, "hy2://") || strings.HasPrefix(line, "hysteria2://")) && g.second == "" {
				g.second = line
			}
			if strings.HasPrefix(line, "vless://") && g.link == "" {
				g.link = line
			}
		}
	}
	if g.url == "" {
		t.Fatal("missing input")
	}

}
