// Package layout verifies the installation directory of privileged components.
package layout

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const Legacy = `C:\Lab`

// Use only the machine-wide value written by the elevated MSI. Never take
// the service directory from HKCU, the current directory or a CLI option.
func Root() string {
	exe, err := os.Executable()
	if err != nil {
		return Legacy
	}
	return registeredRoot(exe, "zakopw.exe")
}

func registeredRoot(exe, filename string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\zakopW\Network`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return Legacy
	}
	defer key.Close()
	path, kind, err := key.GetStringValue("InstallDir")
	if err != nil || kind != registry.SZ {
		return Legacy
	}
	if Pilot {
		channel, k, e := key.GetStringValue("Channel")
		expected := "pilot"
		if Portable {
			expected = "portable"
		}
		if e != nil || k != registry.SZ || channel != expected {
			return Legacy
		}
	}
	if Portable && filename == "zakopW-Desktop.exe" {
		// The portable UI can move. Only the privileged service and core live
		// in the protected, machine-wide installation directory.
		exe = filepath.Join(path, filename)
	}
	return componentRoot(exe, path, filename)
}

func installedRoot(exe, path string) string {
	return componentRoot(exe, path, "zakopw.exe")
}

func componentRoot(exe, path, filename string) string {
	dir := filepath.Clean(path)
	if !filepath.IsAbs(dir) || len(filepath.VolumeName(dir)) != 2 || len(dir) <= 3 || !strings.EqualFold(strings.TrimSuffix(path, `\`), dir) {
		return Legacy
	}
	if strings.EqualFold(exe, filepath.Join(dir, filename)) {
		return dir
	}
	return Legacy
}
func Service() string { return filepath.Join(Root(), "zakopw.exe") }
func Core() string    { return filepath.Join(Root(), "bin", CoreFile) }
func Runtime() string { return filepath.Join(Root(), "client-runtime") }

// DesktopCore only accepts the executable from the registered installation.
// A portable desktop must never execute a fallback binary from C:\Lab.
func DesktopCore() string {
	exe, e := os.Executable()
	if e != nil {
		return ""
	}
	if XrayDesktop && !Pilot {
		host, err := os.Hostname()
		if err != nil || !strings.EqualFold(host, "ZAKOPW-LAB") || !strings.EqualFold(exe, filepath.Join(Legacy, "zakopW-Desktop.exe")) {
			return ""
		}
		for _, marker := range []string{"guest.marker", "service.test"} {
			if _, err := os.Stat(filepath.Join(Legacy, marker)); err != nil {
				return ""
			}
		}
		return filepath.Join(Legacy, "bin", CoreFile)
	}
	dir := registeredRoot(exe, "zakopW-Desktop.exe")
	if dir == Legacy {
		return ""
	}
	return filepath.Join(dir, "bin", CoreFile)
}
func PilotDesktop() bool {
	exe, e := os.Executable()
	return Pilot && e == nil && registeredRoot(exe, "zakopW-Desktop.exe") != Legacy
}

// Both Xray launchers use the protected directory containing xray.exe
// as their working directory. Lab fixtures live one directory higher.
func XrayRoots() string {
	if Pilot {
		return "roots.pem"
	}
	return filepath.Join(Legacy, "roots.pem")
}

// An installed pilot service and its DNS child must both run as SYSTEM.
// Keep the original marker and name restrictions for the lab binaries.
func ControllerAllowed() bool {
	if Pilot {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		return err == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) && Root() != Legacy
	}
	host, err := os.Hostname()
	exe, e := os.Executable()
	_, m := os.Stat(`C:\Lab\guest.marker`)
	return err == nil && e == nil && m == nil && strings.EqualFold(host, "ZAKOPW-LAB") && strings.EqualFold(exe, Service())
}
