// Package driver verifies the prerequisites of the laboratory WFP
// backend. It never starts, stops, updates or removes another app's driver.
package driver

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "ProtonVPNCallout"
const fileName = "ProtonVPN.CalloutDriver.sys"

// Tested x64 package. INF DriverVer and the PE version resource are different.
const testedImage = "BA788FFDC1BD95DD4AA0ECCB1B43A5E512EAE09FB2D8D623E7266BDE65D79E00"

var (
	Missing    = errors.New("wfp-driver-missing")
	Inactive   = errors.New("wfp-driver-inactive")
	Mismatch   = errors.New("wfp-driver-mismatch")
	Unverified = errors.New("wfp-driver-unverified")
)

func expectedPath(system, image string) bool {
	relative := filepath.Join("System32", "drivers", fileName)
	absolute := filepath.Join(system, "drivers", fileName)
	for _, allowed := range []string{absolute, `\??\` + absolute, relative, `\SystemRoot\` + relative, `%SystemRoot%\` + relative} {
		if strings.EqualFold(image, allowed) {
			return true
		}
	}
	return false
}

func verifyImage(r io.Reader) error {
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(r, 1<<20)); err != nil {
		return Unverified
	}
	if fmt.Sprintf("%X", h.Sum(nil)) != testedImage {
		return Mismatch
	}
	return nil
}

// Check the SCM record and on-disk file. This is not an attestation of
// loaded kernel memory. The helper also checks all four live WFP callouts.
func Check() error { return inspect(readOnly) }

type operation uint8

const (
	readOnly operation = iota
	preflight
	start
	stop
)

// The MSI service alone controls its demand-start driver. Keep the legacy
// lab controller read-only. Check ownership afresh before either transition.
func ValidateOwned(product string) error { return owned(product, preflight) }
func StartOwned(product string) error    { return owned(product, start) }
func StopOwned(product string) error     { return owned(product, stop) }

func owned(product string, op operation) error {
	if len(product) != 38 || product[0] != '{' || product[37] != '}' {
		return Unverified
	}
	const services = `SYSTEM\CurrentControlSet\Services\`
	for _, name := range []string{"ProtonVPNService", "ProtonVPN Service"} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, services+name, registry.QUERY_VALUE)
		if err == nil {
			key.Close()
			return Mismatch
		}
		if !errors.Is(err, registry.ErrNotExist) {
			return Unverified
		}
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, services+serviceName, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return Missing
	}
	if err != nil {
		return Unverified
	}
	defer key.Close()
	owner, kind, err := key.GetStringValue("ZakopWOwner")
	if err != nil || kind != registry.SZ || !owns(product, owner) {
		return Mismatch
	}
	return inspect(op)
}

func owns(product, owner string) bool {
	name, ok := strings.CutPrefix(owner, product+"|")
	if !ok {
		return false
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return false
	}
	return validOEM(filepath.Join(filepath.Dir(system), "INF"), name)
}

func validOEM(dir, name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if !strings.EqualFold(filepath.Join(dir, base), name) || !strings.HasPrefix(base, "oem") || !strings.HasSuffix(base, ".inf") || len(base) <= 7 {
		return false
	}
	for _, c := range base[3 : len(base)-4] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func inspect(op operation) error {
	scm, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return Unverified
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(serviceName)
	access := uint32(windows.SERVICE_QUERY_STATUS | windows.SERVICE_QUERY_CONFIG)
	if op == stop {
		access |= windows.SERVICE_STOP
	} else if op == start {
		access |= windows.SERVICE_START
	}
	h, e := windows.OpenService(scm, name, access)
	if errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return Missing
	}
	if e != nil {
		return Unverified
	}
	service := mgr.Service{Handle: h}
	defer service.Close()
	system, e := windows.GetSystemDirectory()
	if e != nil {
		return Unverified
	}
	cfg, e := service.Config()
	if e != nil {
		return Unverified
	}
	if cfg.ServiceType != windows.SERVICE_KERNEL_DRIVER || !expectedPath(system, cfg.BinaryPathName) {
		return Mismatch
	}
	// Never open an arbitrary filename supplied by the service registration.
	f, e := os.Open(filepath.Join(system, "drivers", fileName))
	if e != nil {
		return Unverified
	}
	defer f.Close()
	if e = verifyImage(f); e != nil {
		return e
	}
	status, e := service.Query()
	if e != nil {
		return Unverified
	}
	if op != readOnly && cfg.StartType != windows.SERVICE_DEMAND_START {
		return Inactive
	}
	return transition(&service, status.State, op)
}

type driverService interface {
	Start(...string) error
	Control(svc.Cmd) (svc.Status, error)
	Query() (svc.Status, error)
}

func transition(service driverService, state svc.State, op operation) error {
	if op == preflight && state == svc.Stopped {
		return nil
	}
	want := svc.Running
	if op == stop {
		want = svc.Stopped
	}
	if state == want {
		return nil
	}
	switch {
	case op == start && state == svc.Stopped:
		if e := service.Start(); e != nil && !errors.Is(e, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return Inactive
		}
	case op == stop && state == svc.Running:
		if _, e := service.Control(svc.Stop); e != nil && !errors.Is(e, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return Unverified
		}
	default:
		return Inactive
	}
	for i := 0; i < 50; i++ {
		status, e := service.Query()
		if e != nil {
			return Unverified
		}
		if status.State == want {
			return nil
		}
		if status.State != svc.StartPending && status.State != svc.StopPending {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if op == stop {
		return Unverified
	}
	return Inactive
}
