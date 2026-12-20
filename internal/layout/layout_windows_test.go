package layout

import "testing"

func TestInstalledCore(t *testing.T) {
	if !Pilot {
		t.Skip("installed editions only")
	}
	if CoreFile != "xray.exe" || PipeVersion != "v2" || XrayRoots() != "roots.pem" {
		t.Fatal("installed editions must use Xray, the v2 service and the installed CA bundle")
	}
	if ControllerAllowed() {
		t.Fatal("a test executable must never be accepted as the installed controller")
	}
}

func TestInstalledRoot(t *testing.T) {
	for _, path := range []string{`C:\Program Files\zakopW`, `D:\Сеть и приложения\zakopW`} {
		if got := installedRoot(path+`\ZakopW.exe`, path+`\`); got != path {
			t.Fatal(got)
		}
	}
	for _, path := range []string{"", `C:\`, `D:\Other`, `..\zakopW`, `\\server\share\zakopW`, `C:\user\..\zakopW`, `C:zakopW`} {
		if got := installedRoot(`C:\zakopW\zakopw.exe`, path); got != Legacy {
			t.Fatal(path, got)
		}
	}
}

func TestDesktopAndControllerCannotSwapRoles(t *testing.T) {
	dir := `D:\Apps\zakopW`
	const ui = "zakopW-Desktop.exe"
	for _, test := range []struct{ exe, name, expected string }{
		{dir + `\zakopW-Desktop.exe`, ui, dir},
		{dir + `\zakopw.exe`, ui, Legacy},
		{dir + `\zakopW-Desktop.exe`, "zakopw.exe", Legacy},
		{dir + `\elsewhere\zakopW-Desktop.exe`, ui, Legacy},
	} {
		if result := componentRoot(test.exe, dir, test.name); result != test.expected {
			t.Fatal(test.exe, result)
		}
	}
}
