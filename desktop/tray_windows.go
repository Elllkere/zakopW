package main

import (
	"runtime"
	"sync/atomic"
	"unsafe"

	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"zakopw/internal/desk"
)

var (
	user32      = windows.NewLazySystemDLL("user32.dll")
	notifyIcon  = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")
	postMessage = user32.NewProc("PostMessageW")
)

const (
	iconIdle = 3 + iota
	iconSelective
	iconGlobal
	trayUpdate       = 0x8002
	trayCallback     = 0x8001
	wmClose          = 0x10
	wmPowerBroadcast = 0x218
	resumeAutomatic  = 18
)

// Unicode Win32 ABI. A hidden top-level window receives shell restarts and
// power broadcasts even while WebView2 is hidden.
type windowClass struct {
	size, style                        uint32
	proc                               uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
	smallIcon                          uintptr
}
type screenPoint struct{ x, y int32 }
type windowMessage struct {
	hwnd           uintptr
	message        uint32
	wParam, lParam uintptr
	time           uint32
	point          screenPoint
	private        uint32
}
type iconData struct {
	size               uint32
	hwnd               uintptr
	id, flags, message uint32
	icon               uintptr
	tip                [128]uint16
	state, mask        uint32
	info               [256]uint16
	version            uint32
	title              [64]uint16
	infoFlags          uint32
	guid               windows.GUID
	balloon            uintptr
}
type windowIcons struct{ small, large uintptr }
type trayWindow struct {
	icons     [3]windowIcons
	hwnd      atomic.Uintptr
	available atomic.Bool
	applied   atomic.Uint32
	done      chan struct{}
}

func (t *trayWindow) start(a *App, title string) bool {
	t.done = make(chan struct{})
	ready := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(t.done)
		defer close(ready)
		t.run(a, title, ready)
	}()
	return <-ready
}
func (t *trayWindow) stop() {
	if h := t.hwnd.Load(); h != 0 {
		postMessage.Call(h, wmClose, 0, 0)
		<-t.done
	}
}

func wide(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

func (t *trayWindow) update(state, mode string) {
	id := uint32(iconIdle)
	if state == "connected" {
		switch mode {
		case "selective":
			id = iconSelective
		case "global":
			id = iconGlobal
		}
	}
	if h := t.hwnd.Load(); h != 0 {
		postMessage.Call(h, trayUpdate, uintptr(id), 0)
	}
}

// Multiple editions may have identically titled windows. Never set another process's icon.
func ownWindow(title string) uintptr {
	find := user32.NewProc("FindWindowExW")
	var h uintptr
	for {
		h, _, _ = find.Call(0, h, 0, uintptr(unsafe.Pointer(wide(title))))
		if h == 0 {
			return 0
		}
		var pid uint32
		windows.GetWindowThreadProcessId(windows.HWND(h), &pid)
		if pid == windows.GetCurrentProcessId() {
			return h
		}
	}
}

func appIcon(id, size uintptr) uintptr {
	instance, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	// LR_SHARED keeps the three icon pairs valid for the lifetime of the window.
	icon, _, _ := user32.NewProc("LoadImageW").Call(instance, id, 1, size, size, 0x8000)
	return icon
}

func (t *trayWindow) run(a *App, title string, ready chan<- bool) {
	instance, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	for i := range t.icons {
		id := uintptr(iconIdle + i)
		pair := windowIcons{appIcon(id, 16), appIcon(id, 32)}
		if pair.small == 0 || pair.large == 0 {
			return
		}
		t.icons[i] = pair
	}
	icon := t.icons[0].small
	recreated, _, _ := user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(wide("TaskbarCreated"))))
	data := iconData{id: 1, flags: 7, message: trayCallback, icon: icon}
	data.size = uint32(unsafe.Sizeof(data))
	copy(data.tip[:], windows.StringToUTF16("zakopW"))
	notify := func(action uintptr) bool {
		ok, _, _ := notifyIcon.Call(action, uintptr(unsafe.Pointer(&data)))
		return ok != 0
	}
	setIcons := func(id uintptr) {
		if id < iconIdle || id > iconGlobal {
			return
		}
		pair := t.icons[id-iconIdle]
		small, large := pair.small, pair.large
		data.icon = small
		if !notify(1) {
			return
		}
		t.available.Store(true)
		if h := ownWindow(title); h != 0 {
			// WM_SETICON for the small caption and large taskbar icons.
			postMessage.Call(h, 0x80, 0, small)
			postMessage.Call(h, 0x80, 1, large)
		}
		t.applied.Store(uint32(id))
	}
	proc := windows.NewCallback(func(hwnd, msg, wp, lp uintptr) uintptr {
		switch {
		case msg == trayUpdate:
			if uint32(wp) != t.applied.Load() {
				setIcons(wp)
			}
		case msg == trayCallback && wp == 1:
			switch lp {
			case 0x202:
				a.show() // WM_LBUTTONUP: request focus during the shell callback
			case 0x205:
				a.menu(hwnd) // WM_RBUTTONUP
			}
		case msg == wmPowerBroadcast:
			if wp == resumeAutomatic || wp == 7 {
				go a.resumed()
			}
			return 1
		case recreated != 0 && msg == recreated && data.hwnd != 0:
			t.available.Store(notify(0) || notify(1))
			if id := t.applied.Load(); id != 0 {
				setIcons(uintptr(id))
			}
			if !t.available.Load() {
				go a.show()
			}
		case msg == wmClose:
			user32.NewProc("DestroyWindow").Call(hwnd)
		case msg == 2: // WM_DESTROY
			user32.NewProc("PostQuitMessage").Call(0)
		default:
			r, _, _ := user32.NewProc("DefWindowProcW").Call(hwnd, msg, wp, lp)
			return r
		}
		return 0
	})
	class := windowClass{instance: instance, proc: proc, name: wide("zakopW.Tray")}
	class.size = uint32(unsafe.Sizeof(class))
	atom, _, _ := user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&class)))
	if atom == 0 {
		return
	}
	defer user32.NewProc("UnregisterClassW").Call(atom, instance)
	h, _, _ := user32.NewProc("CreateWindowExW").Call(0, atom, 0, 0, 0, 0, 0, 0, 0, 0, instance, 0)
	if h == 0 {
		return
	}
	data.hwnd = h
	t.hwnd.Store(h)
	defer t.hwnd.Store(0)
	t.available.Store(notify(0))
	setIcons(iconIdle)
	ready <- t.available.Load()
	defer notify(2)
	get, dispatch := user32.NewProc("GetMessageW"), user32.NewProc("DispatchMessageW")
	var msg windowMessage
	for {
		r, _, _ := get.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
	t.available.Store(false)
}

type trayItem struct {
	action, label     string
	checked, disabled bool
}

func trayItems(english, wanted, canConnect bool, mode string) []trayItem {
	label := func(ru, en string) string {
		if english {
			return en
		}
		return ru
	}
	toggle := trayItem{action: "connect", label: label("Подключить", "Connect"), disabled: !canConnect}
	if wanted {
		toggle = trayItem{action: "disconnect", label: label("Отключить", "Disconnect")}
	}
	return []trayItem{toggle,
		{action: "selective", label: label("Выборочный", "Selective"), checked: mode == "selective", disabled: mode == ""},
		{action: "global", label: label("Глобальный", "Global"), checked: mode == "global", disabled: mode == ""},
		{action: "quit", label: label("Выйти", "Quit")},
	}
}

func (a *App) trayItems() []trayItem {
	var opts routing
	if _, err := a.readRules(&opts); err != nil {
		opts.Mode = ""
	}
	canConnect := false
	wanted := a.wanted.Load()
	if !wanted && desk.CanControl() && opts.Mode != "" {
		entries, _ := a.entries()
		for _, e := range entries {
			if e.Selected {
				canConnect = true
				break
			}
		}
	}
	return trayItems(a.english.Load(), wanted, canConnect, opts.Mode)
}

func (a *App) trayAction(action string) error {
	switch action {
	case "connect", "disconnect":
		return a.Control(action)
	case "global", "selective":
		return a.SetMode(action)
	default:
		return invalidMode
	}
}

func (a *App) handleTray(action string) {
	if action == "quit" {
		a.exit()
		return
	}
	err := a.trayAction(action)
	message := ""
	if err != nil {
		message = err.Error()
		a.show()
	}
	wailsRuntime.EventsEmit(a.ctx, "tray-change", message)
}

func (a *App) menu(hwnd uintptr) {
	menu, _, _ := user32.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		return
	}
	defer user32.NewProc("DestroyMenu").Call(menu)
	items := a.trayItems()
	appendMenu := user32.NewProc("AppendMenuW")
	const (
		grayed    = 1
		checked   = 8
		separator = 0x800
	)
	for i, item := range items {
		if i == 1 || item.action == "quit" {
			appendMenu.Call(menu, separator, 0, 0)
		}
		var flags uintptr
		if item.disabled {
			flags |= grayed
		}
		if item.checked {
			flags |= checked
		}
		appendMenu.Call(menu, flags, uintptr(i+1), uintptr(unsafe.Pointer(wide(item.label))))
	}
	var p screenPoint
	user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&p)))
	user32.NewProc("SetForegroundWindow").Call(hwnd)
	cmd, _, _ := user32.NewProc("TrackPopupMenu").Call(menu, 0x102, uintptr(p.x), uintptr(p.y), 0, hwnd, 0)
	postMessage.Call(hwnd, 0, 0, 0)
	if cmd == 0 || cmd > uintptr(len(items)) {
		return
	}
	if item := items[cmd-1]; !item.disabled && !item.checked {
		go a.handleTray(item.action)
	}
}
