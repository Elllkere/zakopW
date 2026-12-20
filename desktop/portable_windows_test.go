//go:build portable && desktop && production

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func TestMain(m *testing.M) {
	if desk.Guest() && os.Getenv("ZAKOPW_PORTABLE_TEST") != "" && setupCommand(os.Args[1:]) {
		return
	}
	os.Exit(m.Run())
}

func TestPortableGuest(t *testing.T) {
	step := os.Getenv("ZAKOPW_PORTABLE_TEST")
	if step == "" || !desk.Guest() {
		t.Skip("guest only")
	}
	if _, err := os.Stat("C:\\Lab\\guest.marker"); err != nil {
		t.Fatal("marker")
	}
	root, err := desk.Root()
	if err != nil || filepath.Base(root) != "data" || os.MkdirAll(root, 0700) != nil {
		t.Fatal("root")
	}
	a := App{root: root, ctx: t.Context(), formats: profiles.Formats{}}
	const renamed = "Проверка 1"
	checkSubscription := os.Getenv("ZAKOPW_CHECK_SUBSCRIPTION") == "1"
	updated := func() int64 {
		t.Helper()
		view, err := a.Load()
		if err != nil {
			t.Fatal("load")
		}
		for _, row := range view.Entries {
			if row.Source == renamed && row.Subscription && row.Schedule.Follow && row.Schedule.Updated > 0 {
				return row.Schedule.Updated
			}
		}
		t.Fatal("subscription metadata")
		return 0
	}
	switch step {
	case "profiles":
		if a.SetupNetwork("install") != nil {
			t.Fatal("profile service install")
		}
		defer func() {
			if a.SetupNetwork("remove") != nil {
				t.Fatal("profile service cleanup")
			}
		}()
		for _, drive := range []string{"D:\\", "E:\\", "F:\\"} {
			raw, e := os.ReadFile(filepath.Join(drive, "subscription.txt"))
			if e != nil {
				continue
			}
			input := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
			clear(raw)
			if profiles.ValidSubscriptionURL(input) {
				if a.Subscription("Probe", input, "", false, 0, profiles.SubscriptionGroup) != nil {
					t.Fatal("subscription unavailable")
				}
				view, err := a.Load()
				if err != nil {
					t.Fatal("profile catalog")
				}
				for _, kind := range []string{"xhttp", "grpc", "finalmask"} {
					attempts, passed := 0, false
					for _, row := range view.Entries {
						if row.Scheme != "vless" || row.Unsupported || row.Source != "Probe" || !(kind == "finalmask" && row.FinalMask || kind == row.Transport) {
							continue
						}
						attempts++
						result, e := a.CheckConnections([]string{row.ID}, "https")
						passed = e == nil && len(result) == 1 && result[0].Millis > 0
						t.Logf("PROFILE %s index=%d https=%t", kind, attempts, passed)
						if passed || attempts >= 2 {
							break
						}
					}
					if !passed {
						t.Errorf("no successful %s probe", kind)
					}
				}
				return
			}
			lines := strings.Fields(input)
			if len(lines) < 1 || len(lines) > 6 {
				t.Fatal("probe input size")
			}
			for i, line := range lines {
				rows, e := a.formats.Parse([]byte(line))
				if e != nil || len(rows) != 1 || rows[0].Scheme != "vless" {
					t.Fatal("probe input")
				}
				ctx, cancel := context.WithTimeout(t.Context(), 11*time.Second)
				ms, _ := probeProxy(ctx, layout.DesktopCore(), rows[0])
				cancel()
				t.Logf("PROFILE %s index=%d https=%t", rows[0].Transport, i+1, ms > 0)
			}
			return
		}
		t.Fatal("missing probe input")
	case "install":
		want := "missing"
		if os.Getenv("ZAKOPW_UPGRADE_TEST") == "1" {
			want = "upgrade"
		}
		if a.NetworkService() != want || a.Status() != "offline" {
			t.Fatal("initial")
		}
		var g Guest
		g.sources(t)
		if checkSubscription {
			if a.ImportInto("VM", g.link, "") != nil || a.Subscription("Demo", g.url, "", true, 0, profiles.SubscriptionGroup) != nil {
				t.Fatal("import")
			}
			snap, loadErr := a.Load()
			if loadErr != nil || len(snap.Groups) != 1 || snap.Groups[0].Name != "Demo" {
				t.Fatal("subscription group")
			}
			if a.Catalog("purgeGroup", snap.Groups[0].ID, "") != nil {
				t.Fatal("purge")
			}
			snap, loadErr = a.Load()
			if loadErr != nil || len(snap.Groups) != 0 || len(snap.Entries) != 2 || !snap.Entries[0].SourceOnly {
				t.Fatal("expected empty subscription")
			}
			if a.Subscription(renamed, "", "Demo", true, 0, "") != nil {
				t.Fatal("rename")
			}
			before := updated()
			time.Sleep(1200 * time.Millisecond)
			if a.Catalog("refresh", renamed, "") != nil || updated() <= before || a.NetworkService() != "missing" {
				t.Fatal("offline refresh")
			}
			snap, loadErr = a.Load()
			if loadErr != nil || len(snap.Entries) < 2 || snap.Entries[1].SourceOnly {
				t.Fatal("did not restore subscription")
			}
		} else if g.link == "" || a.ImportInto("VM", g.link, "") != nil {
			t.Fatal("profile")
		}
		if e := a.Save(Rules{{Name: "Proxy", Action: "proxy", Processes: []string{"C:\\Lab\\selected.exe"}, Domains: []string{"api4.ipif", "discord", "dis.gd", "youtube"}}}); e != nil {
			t.Fatal("save")
		}
		if e := a.SetupNetwork("install"); e != nil {
			t.Fatal("install", e)
		}
		for i := 0; i < 30 && a.Status() == "offline"; i++ {
			time.Sleep(300 * time.Millisecond)
		}
		if a.Status() != "disconnected" {
			t.Fatal("not ready")
		}
	case "prepareBoot":
		if a.SetPreference("CloseToTray", false) != nil || a.Save(Rules{{Name: "Proxy", Action: "proxy", Processes: []string{"C:\\Lab\\selected.exe"}, Domains: []string{"api4.ipif", "equal:stun.cloudflare.com"}}}) != nil || a.Status() != "connected" {
			t.Fatal("boot rules")
		}
	case "exit":
		if a.stopForExit() != nil || !a.resumeSession() || a.Status() != "disconnected" {
			t.Fatal("boot exit")
		}
	case "stage":
		a.restoreSession()
		if a.wanted.Load() || a.resumeSession() {
			t.Fatal("unexpected startup")
		}
		if a.Control("connect") != nil || !a.resumeSession() {
			t.Fatal("remember on")
		}
		if a.stopForExit() != nil || !a.resumeSession() || a.Status() != "disconnected" {
			t.Fatal("exit")
		}
	case "off":
		if a.Control("disconnect") != nil || a.resumeSession() {
			t.Fatal("remember off")
		}
	case "idle":
		a.restoreSession()
		if a.wanted.Load() || a.Status() != "disconnected" {
			t.Fatal("unexpected reconnect")
		}
		if a.Control("connect") != nil || !a.resumeSession() {
			t.Fatal("reconnect")
		}
	case "sites":
		data, err := a.Load()
		if err != nil || data.State != "connected" {
			t.Fatal("session")
		}
		for _, entry := range data.Entries {
			if entry.Selected {
				t.Logf("LOCATION %s found=%t", data.Mode, a.ActiveCountry(entry.ID) != "")
			}
		}
		r := a.CheckWebsite("https://www.google.com/robots.txt")
		t.Logf("SITE %s custom state=%s path=%s http=%d region=%t", data.Mode, r.State, r.Path, r.Status, r.Country != "")
		for _, id := range []string{"cloudflare", "discord", "youtube", "chatgpt", "claude", "github", "netflix", "spotify", "gemini"} {
			t.Run(id, func(t *testing.T) {
				t.Parallel()
				r := a.CheckSite(id)
				t.Logf("SITE %s %s state=%s path=%s http=%d region=%t", data.Mode, id, r.State, r.Path, r.Status, r.Country != "")
			})
		}
	case "connect":
		data, e := a.Load()
		if e != nil || len(data.Entries) < 1 || !data.Entries[0].Selected || len(data.Rules) != 1 {
			t.Fatal("data")
		}
		// Exercise the real resident startup loop after a guest service restart.
		a.restoreSession()
		if !a.wanted.Load() || !a.beforeConnect {
			t.Fatal("restore previous session")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		for ctx.Err() == nil {
			a.monitorOnce(ctx)
			if a.Status() == "connected" {
				break
			}
			time.Sleep(a.monitorInterval())
		}
		if a.Status() != "connected" || a.SetupNetwork("remove") == nil {
			t.Fatal("connected")
		}
		if checkSubscription {
			before := updated()
			rate, err := a.Traffic()
			if err != nil || rate.Generation == 0 {
				t.Fatal("session")
			}
			if a.Catalog("refresh", renamed, "") != nil || updated() <= before {
				t.Fatal("connected refresh")
			}
			next, err := a.Traffic()
			if err != nil || next.Generation != rate.Generation || a.Status() != "connected" {
				t.Fatal("interrupted session")
			}
			if a.Catalog("remove", renamed, "") != nil {
				t.Fatal("test cleanup")
			}
		}
	case "process":
		if err := a.Save(Rules{{Name: "Proxy", Action: "proxy", Processes: []string{"C:\\Lab\\selected.exe"}}}); err != nil || a.Status() != "connected" {
			t.Fatal("save and apply")
		}
	case "auto", "system", "https", "tls":
		var d policy.DNSSettings
		if step == "system" {
			d.Protocol = step
		} else if step != "auto" {
			d = policy.DNSSettings{Protocol: step, Provider: "google", Route: "proxy"}
		}
		if err := a.SetDNS(d); err != nil || a.Status() != "connected" {
			t.Fatal("dns switch")
		}
	case "alternate":
		var g Guest
		g.sources(t)
		if g.second == "" || a.ImportInto("Alternate", g.second, "") != nil {
			t.Fatal("alternate profile")
		}
		data, e := a.Load()
		if e != nil {
			t.Fatal("load")
		}
		for _, entry := range data.Entries {
			if entry.Source == "Alternate" {
				if a.Catalog("select", entry.ID, "") != nil || a.Status() != "connected" {
					t.Fatal("switch")
				}
				return
			}
		}
		t.Fatal("missing alternate")
	case "restore":
		if a.Catalog("remove", "Alternate", "") != nil || a.Status() != "connected" {
			t.Fatal("restore")
		}
	case "global", "selective":
		if e := a.SetMode(step); e != nil || a.Status() != "connected" {
			t.Fatal("mode", e)
		}
	case "disconnect":
		var g Guest
		g.sources(t)
		before, err := a.Traffic()
		if err != nil || before.Generation == 0 || a.ImportInto("Backup", g.link, "") != nil {
			t.Fatal("backup")
		}
		if err := a.Catalog("group", "", "Temporary"); err != nil {
			t.Fatal("group")
		}
		snap, err := a.Load()
		if err != nil || len(snap.Groups) != 1 {
			t.Fatal("read group")
		}
		for _, row := range snap.Entries {
			if row.Source == "VM" && a.Catalog("move", row.ID, snap.Groups[0].ID) != nil {
				t.Fatal("move")
			}
		}
		if err := a.Catalog("purgeGroup", snap.Groups[0].ID, ""); err != nil {
			t.Fatal("switch on removal")
		}
		data, e := a.Load()
		after, err := a.Traffic()
		if e != nil || len(data.Entries) != 1 || !data.Entries[0].Selected || data.Entries[0].Source != "Backup" || data.State != "connected" || err != nil || after.Generation == 0 || after.Generation == before.Generation {
			t.Fatal("live replacement")
		}
		if err := a.Catalog("remove", "Backup", ""); err != nil {
			t.Fatal("last removal")
		}
		data, e = a.Load()
		if e != nil || len(data.Entries) != 0 || data.State != "disconnected" || a.wanted.Load() || a.resumeSession() {
			t.Fatal("did not stop")
		}
		if a.ImportInto("VM", g.link, "") != nil {
			t.Fatal("reimport")
		}
	case "remove":
		if e := a.SetupNetwork("remove"); e != nil {
			t.Fatal("remove", e)
		}
		data, e := a.Load()
		if e != nil || len(data.Entries) != 1 || a.NetworkService() != "missing" {
			t.Fatal("remove preserved data")
		}
	default:
		t.Fatal("step")
	}
}
