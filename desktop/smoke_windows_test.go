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

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

func TestBuiltIcon(t *testing.T) {
	exe, err := filepath.Abs("../bin/zakopW-Desktop.exe")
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
	group := resource(3, windows.RT_GROUP_ICON)
	ico, e := os.ReadFile("assets/zakopW.ico")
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

// Explicit opt-in. The real WebView uses a fresh catalog and profile.
// No control commands, network connections or existing user data.
func TestNativeWindow(t *testing.T) {
	if os.Getenv("ZAKOPW_DESKTOP_SMOKE") != "1" {
		t.Skip("requires WebView2 and an interactive desktop")
	}
	if host, err := os.Hostname(); err != nil || strings.EqualFold(host, "ZAKOPW-LAB") {
		t.Skip("requires non-lab host")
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
	opts.StartHidden = true
	opts.SingleInstanceLock = nil
	done := make(chan string, 1)
	opts.OnDomReady = func(ctx context.Context) {
		runtime.EventsOn(ctx, "test-result", func(args ...interface{}) {
			if len(args) > 0 {
				if msg, ok := args[0].(string); ok {
					done <- msg
				}
			}
			runtime.Quit(ctx)
		})
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(12 * time.Second):
				runtime.Quit(ctx)
			}
		}()
		runtime.WindowExecJS(ctx, `(async()=>{
   try {
    const app=window.go.main.App;
    for(let i=0;i<60&&!document.querySelector('.hero p')?.textContent.includes('Не выбрано подключение');i++) await new Promise(r=>setTimeout(r,100));
    if(!document.querySelector('.power:disabled')||!document.querySelector('.hero h2').textContent.includes('Отключено'))throw Error("Vue did not load");
    await app.Catalog('import','Demo','socks5://203.0.113.1:1080#Example');
    const rules=[{name:'Example',action:'proxy',processes:['Discord.exe'],domains:['.example.org'],prefixes:['198.51.100.0/24']},{name:'Block',action:'block',processes:[],domains:['example.com'],prefixes:[]}];
    await app.Validate(rules);
    await app.Save(rules);
    const snapshot=await app.Load();
    const rate=await app.Traffic();
    if(snapshot.Entries[0].Label!=='Example'||snapshot.Rules[0].domains[0]!=='.example.org'||snapshot.Rules[1].action!=='block'||rate.Down<0)throw Error('bad snapshot');
    window.runtime.EventsEmit('test-result','ok')
   }catch(e){window.runtime.EventsEmit('test-result',String(e))}
  })()`)
	}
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
