package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

const coreExe = "C:\\Lab\\bin\\sing-box.exe"

type ownedCore struct {
	cmd  *exec.Cmd
	job  windows.Handle
	done chan struct{}
	err  error
}

// Assign before sending any configuration. If the owner dies before
// assignment the empty pipe cannot activate a TUN. Afterwards the job
// closes the core automatically, including on an unhandled process exit.
func startCore(p policy.Plan, secret string) (*ownedCore, error) {
	if _, err := net.InterfaceByName(policy.Adapter); err == nil {
		return nil, fmt.Errorf("adapter %s already exists", policy.Adapter)
	}
	rules, _ := p.DomainSet()
	data, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(policy.DomainFile, data, 0600); err != nil {
		return nil, err
	}
	cfg := p.SystemDNSCore()
	cfg["experimental"] = policy.Object{"clash_api": policy.Object{"external_controller": coreAddr, "secret": secret}}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	cmd := exec.Command(coreExe, "run", "-c", "stdin")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		windows.CloseHandle(job)
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	if err == nil {
		err = json.NewEncoder(in).Encode(cfg)
	}
	err = errors.Join(err, in.Close())
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		windows.CloseHandle(job)
		return nil, err
	}
	c := &ownedCore{cmd: cmd, job: job, done: make(chan struct{})}
	go func() { c.err = cmd.Wait(); close(c.done) }()
	return c, nil
}

func (c *ownedCore) stop() error {
	defer windows.CloseHandle(c.job)
	select {
	case <-c.done:
		return errors.Join(fmt.Errorf("core exited unexpectedly"), c.err)
	default:
	}
	err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(c.cmd.Process.Pid))
	if err == nil {
		select {
		case <-c.done:
			return c.err
		case <-time.After(5 * time.Second):
		}
	}
	// No shared console or unresponsive child. Terminate our own job only.
	if e := windows.TerminateJobObject(c.job, 1); e != nil {
		return e
	}
	select {
	case <-c.done:
		fmt.Fprintln(os.Stderr, "core required forced shutdown")
		return nil
	case <-time.After(4 * time.Second):
		return fmt.Errorf("core shutdown not confirmed")
	}
}

func (c *ownedCore) table(ctx context.Context, p policy.Plan) (routes.Table, error) {
	limit, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	var err error
	for {
		var t routes.Table
		t, err = routes.Open(true)
		if err == nil {
			probe, stop := context.WithTimeout(limit, 500*time.Millisecond)
			_, err = coreCall(probe, "")
			stop()
			if err == nil {
				err = t.PrepareOwnedTUN()
			}
			if err == nil {
				err = t.Check(t.Managed(p.Routes), nil)
			}
			if err == nil {
				return t, nil
			}
		}
		select {
		case <-limit.Done():
			return routes.Table{}, fmt.Errorf("core not ready: %w", errors.Join(err, limit.Err()))
		case <-c.done:
			return routes.Table{}, fmt.Errorf("core exited before activation")
		case <-time.After(120 * time.Millisecond):
		}
	}
}
