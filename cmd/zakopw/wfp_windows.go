package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

// Only the lab guest has the driver, executable and marker. The helper owns
// a dynamic WFP session. Its stdin has a single writer in this process.
type wfpLease struct {
	active  int
	replies chan string
	input   io.WriteCloser
	cmd     *exec.Cmd
	done    chan struct{}
	err     error
}

func (l *wfpLease) close(clean bool) error {
	if clean {
		_, _ = l.input.Write([]byte{'C'})
	}
	l.input.Close()
	timeout := 5 * time.Second
	if !clean {
		timeout += routes.ProcessLease * time.Second
	}
	select {
	case <-l.done:
		return l.err
	case <-time.After(timeout):
		l.cmd.Process.Kill()
		<-l.done
		return fmt.Errorf("WFP helper shutdown timed out")
	}
}

func validateApps(p policy.Plan) error {
	if len(p.Apps()) > 32 {
		return fmt.Errorf("more than 32 applications")
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	dir := filepath.Dir(self)
	var reserved []os.FileInfo
	for _, file := range []string{self, filepath.Join(dir, "wfp-route.exe"), filepath.Join(dir, "bin", "sing-box.exe")} {
		info, e := os.Stat(file)
		if e != nil {
			return e
		}
		reserved = append(reserved, info)
	}
	for _, path := range p.Apps() {
		app, e := os.Stat(path)
		if e != nil {
			return e
		}
		if !app.Mode().IsRegular() {
			return fmt.Errorf("invalid process file")
		}
		for _, info := range reserved {
			if os.SameFile(info, app) {
				return fmt.Errorf("duplicate application or routing component %s", path)
			}
		}
		reserved = append(reserved, app)
	}
	return nil
}
func wfpPacket(p policy.Plan) string {
	var b strings.Builder
	fmt.Fprintln(&b, len(p.Apps()), len(p.Routes))
	for _, app := range p.Apps() {
		fmt.Fprintln(&b, app)
	}
	for _, prefix := range p.Routes {
		fmt.Fprintln(&b, prefix)
	}
	return b.String()
}

var errRejected = errors.New("WFP transaction rejected")

func (l *wfpLease) update(p policy.Plan) error {
	if _, e := io.WriteString(l.input, "U"+wfpPacket(p)); e != nil {
		return e
	}
	select {
	case reply := <-l.replies:
		if reply == "APPLIED" {
			return nil
		}
		if strings.HasPrefix(reply, "REJECT ") {
			return fmt.Errorf("%w: %s", errRejected, reply)
		}
		return fmt.Errorf("WFP update: %s", reply)
	case <-l.done:
		return fmt.Errorf("WFP exited")
	case <-time.After(7 * time.Second):
		return fmt.Errorf("WFP acknowledgement timeout")
	}
}

func startWFP(ctx context.Context, p policy.Plan) (*wfpLease, error) {
	host, e := os.Hostname()
	if e != nil || !strings.EqualFold(host, "ZAKOPW-LAB") {
		return nil, fmt.Errorf("WFP requires the lab guest")
	}
	if _, e = os.Stat("C:\\Lab\\guest.marker"); e != nil {
		return nil, e
	}
	self, e := os.Executable()
	if e != nil {
		return nil, e
	}
	dir := filepath.Dir(self)
	helper := filepath.Join(dir, "wfp-route.exe")
	if e = validateApps(p); e != nil {
		return nil, e
	}
	cmd := exec.Command(helper, "--managed", fmt.Sprint(routes.ProcessLease))
	cmd.Stderr = os.Stderr
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		in.Close()
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		in.Close()
		out.Close()
		return nil, e
	}
	l := &wfpLease{input: in, cmd: cmd, done: make(chan struct{}), replies: make(chan string, 2)}
	go func() {
		scan := bufio.NewScanner(out)
		for scan.Scan() {
			l.replies <- scan.Text()
		}
		close(l.replies)
		l.err = cmd.Wait()
		close(l.done)
	}()
	if _, e = io.WriteString(in, wfpPacket(p)); e != nil {
		l.close(true)
		return nil, e
	}
	select {
	case line := <-l.replies:
		if strings.Contains(line, "READY dual ALE_APP_ID TCP_CONNECT UDP_BIND TUN_SOURCE_GUARD") {
			fmt.Println(line)
			return l, nil
		}
		e = fmt.Errorf("WFP setup failed: %s", line)
	case <-ctx.Done():
		e = ctx.Err()
	case <-time.After(12 * time.Second):
		e = fmt.Errorf("WFP startup timeout")
	}
	l.close(true)
	return nil, e
}
