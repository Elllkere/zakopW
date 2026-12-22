//go:build desktop && production

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

func TestBuiltIcon(t *testing.T) {
	exe, err := filepath.Abs("../bin/lab/zakopW-Desktop.exe")
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.LoadLibraryEx(exe, 0, windows.LOAD_LIBRARY_AS_DATAFILE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.FreeLibrary(h)
	resource := func(id uint16, kind windows.ResourceID) []byte {
		r, e := windows.FindResource(h, windows.ResourceID(id), kind)
		if e != nil {
			t.Fatal(e)
		}
		data, e := windows.LoadResourceData(h, r)
		if e != nil {
			t.Fatal(e)
		}
		return data
	}
	for n, name := range []string{"zakopW", "selective", "global"} {
		group := resource(uint16(iconIdle+n), windows.RT_GROUP_ICON)
		ico, e := os.ReadFile("assets/" + name + ".ico")
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(group[:6], ico[:6]) {
			t.Fatal("icon group differs")
		}
		for i := 0; i < int(binary.LittleEndian.Uint16(ico[4:])); i++ {
			entry := ico[6+16*i:]
			pos := binary.LittleEndian.Uint32(entry[12:])
			size := binary.LittleEndian.Uint32(entry[8:])
			id := binary.LittleEndian.Uint16(group[6+14*i+12:])
			if !bytes.Equal(resource(id, windows.RT_ICON), ico[pos:pos+size]) {
				t.Fatalf("icon %d differs", i)
			}
		}
	}

}

func checkWindowIcons(t *testing.T, app *App, title string) bool {
	h := ownWindow(title)
	if h == 0 {
		t.Log("own window not found")
		return false
	}
	get := user32.NewProc("SendMessageTimeoutW")
	var seen = map[uintptr]bool{}
	for _, tc := range []struct {
		state, mode string
		id          uintptr
	}{{"disconnected", "global", iconIdle}, {"connected", "selective", iconSelective}, {"connected", "global", iconGlobal}, {"waiting", "global", iconIdle}} {
		app.tray.update(tc.state, tc.mode)
		pair := app.tray.icons[tc.id-iconIdle]
		small, large := pair.small, pair.large
		if small == 0 || large == 0 {
			return false
		}
		seen[small] = true
		ok := false
		for i := 0; i < 60; i++ {
			var a, b uintptr
			get.Call(h, 0x7f, 0, 0, 2, 100, uintptr(unsafe.Pointer(&a)))
			get.Call(h, 0x7f, 1, 0, 2, 100, uintptr(unsafe.Pointer(&b)))
			if i == 59 {
				t.Logf("icon %d applied %d small %x/%x large %x/%x", tc.id, app.tray.applied.Load(), a, small, b, large)
			}
			if app.tray.applied.Load() == uint32(tc.id) && a == small && b == large {
				ok = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !ok {
			return false
		}
	}
	return len(seen) == 3
}

// Explicit opt-in. The real WebView uses a fresh catalog and profile.
// No control commands, network connections or existing user data.
func TestNativeWindow(t *testing.T) {
	if os.Getenv("ZAKOPW_DESKTOP_SMOKE") != "1" {
		t.Skip("requires WebView2 and an interactive desktop")
	}
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	guest := strings.EqualFold(host, "ZAKOPW-LAB")
	if guest {
		if _, err := os.Stat("guest.marker"); err != nil {
			t.Skip("requires lab marker")
		}
	}
	// Unlike main, testing runs this function on its own goroutine.
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	if e := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); e != nil {
		t.Fatal(e)
	}
	defer windows.CoUninitialize()
	dir := t.TempDir()
	opts := windowOptions(dir)
	opts.Title = "zakopW Native Window Test"
	app := opts.Bind[0].(*App)
	opts.StartHidden = true
	opts.SingleInstanceLock = nil
	done := make(chan string, 1)
	testPicker := !guest && os.Getenv("ZAKOPW_SVG_CANCEL") == "1"
	pickerCancelled := make(chan struct{})
	opts.OnDomReady = func(ctx context.Context) {
		if !app.tray.available.Load() {
			done <- "tray registration failed"
			app.exit()
			return
		}
		if guest || os.Getenv("ZAKOPW_TRAY_SMOKE") == "1" {
			app.hideOnClose.Store(true)
			h := ownWindow(opts.Title)
			visible := func(want bool) bool {
				for i := 0; i < 50; i++ {
					if r, _, _ := user32.NewProc("IsWindowVisible").Call(h); h != 0 && (r != 0) == want {
						return true
					}
					time.Sleep(50 * time.Millisecond)
				}
				return false
			}
			for i := 0; i < 3; i++ {
				postMessage.Call(app.tray.hwnd.Load(), trayCallback, 1, 0x202)
				if !visible(true) {
					done <- "tray did not restore window"
					app.exit()
					return
				}
				// PostMessage does not give a background process the foreground
				// rights of a real shell click. Verify activation in the offline VM.
				front, _, _ := user32.NewProc("GetForegroundWindow").Call()
				t.Logf("synthetic tray cycle %d foreground=%t", i+1, front == h)
				runtime.Quit(ctx)
				if !visible(false) {
					done <- "window remained visible"
					app.exit()
					return
				}
			}
		}
		runtime.EventsOn(ctx, "test-result", func(args ...interface{}) {
			if len(args) > 0 {
				if msg, ok := args[0].(string); ok {
					if msg == "ok" && testPicker {
						select {
						case <-pickerCancelled:
						default:
							msg = "native picker was never cancelled"
						}
					}
					if msg == "ok" && !checkWindowIcons(t, app, opts.Title) {
						msg = "tray or window icons did not change"
					}
					done <- msg
				}
			}
			app.exit()
		})
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(12 * time.Second):
				app.exit()
			}
		}()
		if testPicker {
			go func() {
				for i := 0; i < 100; i++ {
					h, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(wide("#32770"))), uintptr(unsafe.Pointer(wide(svgTitle))))
					var pid uint32
					if h != 0 {
						user32.NewProc("GetWindowThreadProcessId").Call(h, uintptr(unsafe.Pointer(&pid)))
						if pid == uint32(os.Getpid()) {
							// WM_COMMAND, IDCANCEL only in this test process.
							if sent, _, _ := postMessage.Call(h, 0x111, 2, 0); sent != 0 {
								close(pickerCancelled)
							}
							return
						}
					}
					time.Sleep(80 * time.Millisecond)
				}
			}()
			runtime.WindowExecJS(ctx, "window.testPickerCancel=true")
		}
		runtime.WindowExecJS(ctx, `(async()=>{
   try {
    const app=window.go.main.App;
    for(let i=0;i<60&&!['Не выбрано подключение','No connection selected'].includes(document.querySelector('.hero p')?.textContent.trim());i++) await new Promise(r=>setTimeout(r,100));
    if(!document.querySelector('.power:disabled')||!['Отключено','Disconnected'].includes(document.querySelector('.hero h2').textContent.trim()))throw Error("Vue did not load");
    if((await app.Load()).LAN.enabled)throw Error('LAN enabled by default');
    document.querySelectorAll('nav button')[6].click();await Promise.resolve();
    document.querySelector('[data-lan]').click();await Promise.resolve();
    document.querySelector('[data-lan-enable]').click();await Promise.resolve();
    if(document.querySelector('[data-lan-address]'))throw Error('LAN requires an address');
    document.querySelector('dialog .primary').click();
    for(let i=0;i<50&&document.querySelector('dialog[open]');i++)await new Promise(r=>setTimeout(r,50));
    const lan=(await app.Load()).LAN;
    if(!lan.enabled||lan.address!=='0.0.0.0'||lan.port!==10808)throw Error('LAN defaults did not persist');
    await app.SetLAN({...lan,enabled:false});
    if(window.testPickerCancel){
     const pause=()=>new Promise(resolve=>setTimeout(resolve,70));
     document.querySelectorAll('nav button')[5].click();await pause();
     document.querySelector('[data-site-add]').click();await pause();
     const picker=document.querySelector('[data-svg-file]');
     picker.click();await pause();
     for(let i=0;i<110&&picker.disabled;i++)await pause();
     if(!document.querySelector('[data-site-editor][open]')||picker.disabled||document.querySelector('[data-site-editor] [role=alert]')) throw Error('SVG picker cancellation failed');
     document.querySelector('[data-svg-toggle]').click();await pause();
     if(!document.querySelector('[data-svg-code]'))throw Error('editor unresponsive after cancel')
    }
    await app.Catalog('import','Demo','vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.1:443?security=tls&type=tcp#Example');
    const rules=[{name:'Example',action:'proxy',processes:['Discord.exe'],domains:['.example.org'],prefixes:['198.51.100.0/24']},{name:'Block',action:'block',processes:[],domains:['example.com'],prefixes:[]}];
    rules[0].excludedDomains=['starts:ads.'];
    rules[1].disabled=true;
    await app.Validate(rules);
    await app.Save(rules);
    const snapshot=await app.Load();
    if(snapshot.Rules[0].excludedDomains[0]!=='starts:ads.')throw Error('domain exclusion lost');
    if(snapshot.Rules[0].disabled||!snapshot.Rules[1].disabled)throw Error('disabled rule lost');
    snapshot.Rules[1].disabled=false;
    await app.Save(snapshot.Rules);
    if((await app.Load()).Rules[1].disabled)throw Error('rule did not reactivate');
    const entry=snapshot.Entries[0], fields=await app.ConnectionFields(entry.ID,0);
    if(fields.User || fields.Password || fields.Scheme!=='vless' || fields.Fragments.length) throw Error('unexpected edit fields');
    if((await app.RevealConnection(entry.ID,0,'User')).length!==36)throw Error('reveal failed')
    if((await app.ConnectionIssue({ID:entry.ID,Label:entry.Label,Host:'123',Port:443,Fields:fields}))!=='host')throw Error('validation failed')
    fields.Transport='grpc';
    fields.ServiceName='demo';
    await app.EditConnection({ID:entry.ID,Label:entry.Label,Host:entry.Host,Port:entry.Port,Fields:fields});
    const edited=await app.ConnectionFields(entry.ID,0);
    if(edited.ServiceName!=='demo'||edited.Transport!=='grpc'||edited.User)throw Error('edit did not persist');
    const rate=await app.Traffic();
    if(snapshot.Entries[0].Label!=='Example'||snapshot.Rules[0].domains[0]!=='.example.org'||snapshot.Rules[1].action!=='block'||rate.Down<0)throw Error('bad snapshot');
    window.runtime.EventsEmit('test-result','ok')
   }catch(e){window.runtime.EventsEmit('test-result',String(e))}
  })()`)
	}
	resident(opts, true)
	if e := wails.Run(opts); e != nil {
		t.Fatal(e)
	}
	select {
	case result := <-done:
		if result != "ok" {
			t.Fatal(result)
		}
	default:
		t.Fatal("no reply from WebView")
	}
	if _, e := os.Stat(filepath.Join(dir, "rules.json")); e != nil {
		t.Fatal(e)
	}
	// Let the WebView subprocess release its temporary profile.
	time.Sleep(time.Second)
}
