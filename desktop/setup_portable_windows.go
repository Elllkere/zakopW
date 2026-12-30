//go:build portable

package main

import (
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"zakopw/internal/desk"
	"zakopw/internal/layout"
)

//go:embed network.msi
var networkPackage []byte

var setupError = errors.New("Не удалось изменить службу. Проверьте права и наличие другой версии zakopW.")
var setupCancelled = errors.New("Запрос прав администратора отменён.")

func ownerSID() string {
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return ""
	}
	return user.User.Sid.String()
}

func installedNetwork(owner string) (state, product string) {
	return inspectNetwork(owner, nil)
}

func networkPackageVersion() string {
	var version string
	inspectNetwork(ownerSID(), &version)
	return version
}

func inspectNetwork(owner string, packageVersion *string) (state, product string) {
	const flags = registry.QUERY_VALUE | registry.WOW64_64KEY
	svc, se := registry.OpenKey(registry.LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\"+desk.ServiceName, flags)
	if se == nil {
		svc.Close()
	}
	key, e := registry.OpenKey(registry.LOCAL_MACHINE, "SOFTWARE\\zakopW\\Network", flags)
	if e != nil {
		if errors.Is(e, registry.ErrNotExist) && errors.Is(se, registry.ErrNotExist) {
			return "missing", ""
		}
		return "conflict", ""
	}
	defer key.Close()
	sid, _, _ := key.GetStringValue("OwnerSID")
	product, _, e = key.GetStringValue("ProductCode")
	if sid != owner || owner == "" || e != nil || !layout.PilotDesktop() {
		return "conflict", ""
	}
	if _, e = windows.GUIDFromString(product); e != nil {
		return "conflict", ""
	}
	if version, _, _ := key.GetStringValue("PipeVersion"); version != layout.PipeVersion {
		if version != "" && version != "v2" {
			return "conflict", ""
		}
		return "upgrade", product
	}
	version, _, err := key.GetStringValue("PackageVersion")
	if errors.Is(err, registry.ErrNotExist) {
		version = "0.19.0"
	} // First v3 release
	if _, ok := versionNumber(version); ok && packageVersion != nil {
		*packageVersion = version
	}
	return serviceCompatibility(version), product
}

func (a *App) NetworkService() string {
	if desk.ControlDisabled() {
		return "missing"
	}
	state, _ := installedNetwork(ownerSID())
	return state
}

func (a *App) SetupNetwork(action string) error {
	if desk.ControlDisabled() {
		return setupError
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.NetworkService()
	upgrading := state == "upgrade"
	if a.wanted.Load() || a.exiting.Load() || a.Status() == "connected" ||
		!((action == "install" && (state == "missing" || state == "upgrade")) || (action == "remove" && state == "installed")) {
		return setupError
	}
	a.cancelScheduled()
	if err := elevateSetup(action); err != nil {
		return err
	}
	state = a.NetworkService()
	if (action == "install" && state != "installed") || (action == "remove" && state != "missing") {
		return setupError
	}
	a.upgradePending = false
	// A manual upgrade unblocks the restore skipped at startup. The updater
	// runs before Wails starts and will use the normal startup path instead.
	if upgrading && a.ctx != nil && !a.exiting.Load() && a.resumeSession() {
		a.restoreSession()
	}
	a.revision.Add(1)
	return nil
}

// SHELLEXECUTEINFOW on Windows x64. Elevate just the setup branch of this
// executable. No user-supplied path, command or MSI crosses this boundary.
type shellExecInfo struct {
	size, mask                 uint32
	hwnd                       uintptr
	verb, file, args, dir      *uint16
	show                       int32
	instance, list, class, key uintptr
	hotkey                     uint32
	icon                       uintptr
	process                    windows.Handle
}

func elevateSetup(action string) error {
	if desk.ControlDisabled() {
		return setupError
	}
	exe, err := os.Executable()
	if err != nil {
		return setupError
	}
	info := shellExecInfo{mask: 0x40 | 0x100, verb: wide("runas"), file: wide(exe), args: wide("--network-" + action + " " + ownerSID())}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, e := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 || info.process == 0 {
		if errors.Is(e, windows.ERROR_CANCELLED) {
			return setupCancelled
		}
		return setupError
	}
	defer windows.CloseHandle(info.process)
	var code uint32
	if _, e = windows.WaitForSingleObject(info.process, windows.INFINITE); e != nil || windows.GetExitCodeProcess(info.process, &code) != nil || code != 0 {
		return setupError
	}
	return nil
}

func setupCommand(args []string) bool {
	if len(args) != 2 || (args[0] != "--network-install" && args[0] != "--network-remove") {
		return false
	}
	if runSetup(args[0] == "--network-install", args[1]) != nil {
		os.Exit(1)
	}
	return true
}
func runSetup(install bool, owner string) error {
	if desk.ControlDisabled() {
		return setupError
	}
	sid, err := windows.StringToSid(owner)
	if err != nil || !strings.HasPrefix(owner, "S-1-5-21-") || sid.String() != owner || !windows.GetCurrentProcessToken().IsElevated() {
		return setupError
	}
	state, product := installedNetwork(owner)
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return setupError
	}
	args := []string{"/x", product}
	if install {
		if state != "missing" && state != "upgrade" {
			return setupError
		}
		// Stage only embedded bytes, in a directory ordinary users cannot modify.
		pf, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		if e != nil {
			return setupError
		}
		dir, e := os.MkdirTemp(pf, "zakopW-setup-")
		if e != nil {
			return setupError
		}
		defer os.Remove(dir)
		file := filepath.Join(dir, "network.msi")
		if e = os.WriteFile(file, networkPackage, 0600); e != nil {
			return setupError
		}
		defer os.Remove(file)
		args = []string{"/i", file, "ZAKOPW_OWNER=" + owner}
	} else if state != "installed" {
		return setupError
	}
	cmd := exec.Command(filepath.Join(system, "msiexec.exe"), append(args, "/qn", "/norestart")...)
	cmd.Dir = system
	return cmd.Run()
}
