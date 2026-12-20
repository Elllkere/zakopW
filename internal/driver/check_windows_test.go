package driver

import (
	"golang.org/x/sys/windows/svc"
	"os"
	"strings"
	"testing"
)

func TestDriverPaths(t *testing.T) {
	const system = `C:\Windows\System32`
	for _, prefix := range []string{`\SystemRoot\`, `%SystemRoot%\`, `C:\Windows\`, `\??\C:\Windows\`, ""} {
		if !expectedPath(system, prefix+`SYSTEM32\drivers\`+fileName) {
			t.Fatal(prefix)
		}
	}
	for _, path := range []string{"", fileName, `D:\Windows\System32\drivers\` + fileName, `\\host\share\` + fileName, system + `\drivers\..\` + fileName, system + `\drivers\` + fileName + " extra", system + `\drivers\another.sys`} {
		if expectedPath(system, path) {
			t.Fatal(path)
		}
	}
}
func TestUnknownDriverImage(t *testing.T) {
	if verifyImage(strings.NewReader("unrecognised driver")) != Mismatch {
		t.Fatal("unverified image accepted")
	}
}
func TestPinnedImage(t *testing.T) {
	f, e := os.Open("../../.tools/evidence/win-app/" + fileName)
	if os.IsNotExist(e) {
		t.Skip("locally supplied signed package only")
	}
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = verifyImage(f); e != nil {
		t.Fatal(e)
	}
}

func TestPublishedInfName(t *testing.T) {
	dir := `C:\Windows\INF`
	for _, name := range []string{"oem1.inf", "OEM123.INF"} {
		if !validOEM(dir, dir+"\\"+name) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"oem.inf", "oem-1.inf", "oem2.inf.exe", "..\\INF\\oem1.inf", "folder\\oem1.inf", "oemX.inf"} {
		if validOEM(dir, dir+"\\"+name) {
			t.Fatal(name)
		}
	}
}

type simulatedDriver struct {
	state         svc.State
	starts, stops int
}

func (d *simulatedDriver) Start(...string) error { d.starts++; d.state = svc.Running; return nil }
func (d *simulatedDriver) Control(c svc.Cmd) (svc.Status, error) {
	if c != svc.Stop {
		return svc.Status{}, Unverified
	}
	d.stops++
	d.state = svc.Stopped
	return d.Query()
}
func (d *simulatedDriver) Query() (svc.Status, error) { return svc.Status{State: d.state}, nil }

func TestDemandDriver(t *testing.T) {
	d := &simulatedDriver{state: svc.Stopped}
	if transition(d, d.state, readOnly) != Inactive || transition(d, d.state, preflight) != nil || d.starts != 0 {
		t.Fatal("probe started driver")
	}
	for i := 1; i <= 3; i++ {
		for _, op := range []operation{start, start, readOnly, stop, stop} {
			if err := transition(d, d.state, op); err != nil {
				t.Fatal(err)
			}
		}
		if d.starts != i || d.stops != i || d.state != svc.Stopped {
			t.Fatal("wrong lifecycle")
		}
	}
	if transition(d, svc.StopPending, start) == nil || d.starts != 3 {
		t.Fatal("raced a pending stop")
	}
}
