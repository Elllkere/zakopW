// Package desk connects the desktop to an already running guest controller.
// No network configuration or privileged process is started by the UI.
package desk

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"zakopw/internal/driver"
	"zakopw/internal/layout"
)

func Root() (string, error) {
	dir, e := os.UserCacheDir()
	if e != nil {
		return "", e
	}
	if layout.Portable {
		if !filepath.IsAbs(dir) {
			return "", errors.New("LOCALAPPDATA must be an absolute path")
		}
		return filepath.Join(dir, "zakopW-Portable"), nil
	}
	if layout.XrayDesktop && !layout.Pilot {
		return filepath.Join(dir, "zakopW-Xray-Lab"), nil
	}
	return filepath.Join(dir, "zakopW"), nil
}
func Rules(dir string) string { return filepath.Join(dir, "rules.json") }
func DB(dir string) string    { return filepath.Join(dir, "desktop.db") }

func endpoint() (string, string, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return "", "", e
	}
	sid := u.User.Sid.String()
	return "\\\\.\\pipe\\zakopW-lab-" + sid, "D:P(A;;GA;;;" + sid + ")", nil
}

// Preserve the two-byte reply. 0 and 1 retain the original generic
// failure/success meanings. Never forward diagnostic text to the UI.
var (
	ErrUplink      = errors.New("uplink-dns")
	ErrEndpoint    = errors.New("server-address")
	ErrProfile     = errors.New("profile-plan")
	ErrApps        = errors.New("app-paths")
	ErrRecovery    = errors.New("dns-recovery")
	ErrAdapterBusy = errors.New("adapter-busy")
	ErrCore        = errors.New("xray-start")
	ErrTun         = errors.New("tun-ready")
	ErrWFP         = errors.New("wfp-start")
	ErrLocalDNS    = errors.New("local-dns")
	ErrDNSRules    = errors.New("dns-rules")
	ErrGlobalDNS   = errors.New("global-dns")
	ErrRoutes      = errors.New("route-sync")
	ErrDriverStart = errors.New("driver-start")
)

var failureReplies = [...]error{
	2: driver.Missing, 3: driver.Inactive, 4: driver.Mismatch, 5: driver.Unverified,
	6:  ErrUplink,
	7:  ErrEndpoint,
	8:  ErrProfile,
	9:  ErrApps,
	10: ErrRecovery,
	11: ErrAdapterBusy,
	12: ErrCore,
	13: ErrTun,
	14: ErrWFP,
	15: ErrLocalDNS,
	16: ErrDNSRules,
	17: ErrGlobalDNS,
	18: ErrRoutes,
	19: ErrDriverStart,
}

// Keep stage codes intact through cancellation and cleanup errors.
func FailureToken(err error) string {
	for _, cause := range failureReplies {
		if cause != nil && errors.Is(err, cause) {
			return cause.Error()
		}
	}
	return ""
}

func replyCode(fields []string) byte {
	if fields[0] == "OK" {
		return 1
	}
	if len(fields) == 5 && fields[0] == "ERROR" {
		for code, err := range failureReplies {
			if err != nil && fields[4] == err.Error() {
				return byte(code)
			}
		}
	}
	return 0
}

var verbs = []string{"status", "connect", "disconnect", "reload", "traffic"}

type Rate struct{ Generation, Down, Up uint64 }

func Traffic() (Rate, error) {
	var r Rate
	state, e := send("traffic", &r)
	if state == Offline {
		return Rate{}, nil
	}
	return r, e
}

const Offline = "offline"

func Send(action string) (string, error) {
	return send(action, nil)
}
func send(action string, rate *Rate) (string, error) {
	return dispatch(action, rate, nil)
}
func Apply(action string, load func() (*Activation, error)) (string, error) {
	return dispatch(action, nil, load)
}
func Guest() bool {
	host, err := os.Hostname()
	return err == nil && strings.EqualFold(host, "ZAKOPW-LAB")
}

// A temporary catalog alone does not isolate a portable client from the
// machine-wide service. Disable all dispatches for the life of this process.
var controlDisabled atomic.Bool

func DisableControl() { controlDisabled.Store(true) }

// ControlDisabled also guards operations outside the command pipe, including
// MSI setup. A regular Portable process must still be able to install a
// missing service, so this is deliberately separate from CanControl.
func ControlDisabled() bool { return controlDisabled.Load() }

func CanControl() bool {
	if ControlDisabled() {
		return false
	}
	if layout.Pilot {
		return layout.PilotDesktop()
	}
	return Guest()
}
func dispatch(action string, rate *Rate, load func() (*Activation, error)) (string, error) {
	if !CanControl() {
		return Offline, errors.New("not an installed client")
	}
	pid, e := servicePID()
	if e == nil {
		var payload []byte
		if action == "connect" || action == "reload" {
			if load == nil {
				return "disconnected", errors.New("missing settings")
			}
			a, err := load()
			if err != nil {
				return "disconnected", err
			}
			payload, err = encodeActivation(a)
			if err != nil {
				return "disconnected", err
			}
			defer clear(payload)
		}
		return transaction(servicePipe, action, rate, pid, payload)
	}
	if layout.Pilot || layout.XrayDesktop || !errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return Offline, e
	}
	name, _, e := endpoint()
	if e != nil {
		return Offline, e
	}
	return request(name, action, rate)
}
func exchange(name, action string) (string, error) {
	return request(name, action, nil)
}
func request(name, action string, rate *Rate) (string, error) {
	return transaction(name, action, rate, 0, nil)
}
func transaction(name, action string, rate *Rate, pid uint32, payload []byte) (string, error) {
	for i, v := range verbs {
		if action != v {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var c net.Conn
		var e error
		if pid != 0 {
			c, e = dialService(ctx, pid)
		} else {
			c, e = winio.DialPipeContext(ctx, name)
		}
		if e != nil {
			return Offline, e
		}
		defer c.Close()
		wait := 45 * time.Second
		if action == "status" || action == "traffic" {
			wait = 2 * time.Second
		}
		c.SetDeadline(time.Now().Add(wait))
		if _, e = c.Write([]byte{byte(i)}); e != nil {
			return Offline, e
		}
		if len(payload) > 0 {
			if e = sendActivation(c, payload); e != nil {
				return Offline, e
			}
		}
		var b [2]byte
		if _, e = io.ReadFull(c, b[:]); e != nil {
			return Offline, e
		}
		state := "disconnected"
		if b[0] == 1 {
			state = "connected"
		}
		if int(b[1]) < len(failureReplies) && failureReplies[b[1]] != nil {
			return state, failureReplies[b[1]]
		}
		if b[1] != 1 {
			return state, errors.New("command rejected")
		}
		if rate != nil && state == "connected" {
			if e = binary.Read(c, binary.LittleEndian, rate); e != nil {
				return state, e
			}
		}
		return state, nil
	}
	return Offline, errors.New("unexpected command")
}

// Serve is reached only after the existing guest and singleton checks.
// Session lifetime is controlled through explicit commands.
func Serve(ctx context.Context, run func(io.Reader, io.Writer) error) error {
	name, acl, e := endpoint()
	if e != nil {
		return e
	}
	l, e := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: acl})
	if e != nil {
		return e
	}
	return serve(ctx, l, run)
}
func serve(ctx context.Context, l net.Listener, run func(io.Reader, io.Writer) error) error {
	return serveRequests(ctx, l, run, nil)
}
func serveRequests(ctx context.Context, l net.Listener, run func(io.Reader, io.Writer) error, service *Service) error {
	defer l.Close()
	in, cmd := io.Pipe()
	out, reply := io.Pipe()
	defer in.Close()
	defer reply.Close()
	// Drain asynchronous termination notices even between GUI connections.
	answers := make(chan []string)
	go func() {
		defer close(answers)
		defer l.Close()
		s := bufio.NewScanner(out)
		for s.Scan() {
			f := strings.Fields(s.Text())
			if len(f) < 4 || f[1] == "ready" || f[1] == "session" {
				continue
			}
			select {
			case answers <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	stop := context.AfterFunc(ctx, func() { l.Close(); out.Close() })
	defer stop()
	defer out.Close()
	go func() {
		defer cmd.Close()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			var b [1]byte
			if _, e = io.ReadFull(c, b[:]); e != nil || int(b[0]) >= len(verbs) {
				c.Close()
				continue
			}
			action := verbs[b[0]]
			if service != nil && (action == "connect" || action == "reload") {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				a, err := receiveActivation(c)
				if err != nil {
					c.Write([]byte{0, 0})
					c.Close()
					continue
				}
				service.pending.Store(a)
			}
			c.SetDeadline(time.Now().Add(45 * time.Second))
			if _, e = fmt.Fprintln(cmd, action); e != nil {
				c.Close()
				return
			}
			f, ok := <-answers
			if service != nil {
				service.pending.Store(nil)
			}
			if !ok || f[1] != action {
				c.Close()
				return
			}
			result := make([]byte, 2)
			if f[2] == "connected" {
				result[0] = 1
			}
			result[1] = replyCode(f)
			if action == "traffic" && result[0] == 1 && result[1] == 1 {
				if len(f) != 6 {
					result[1] = 0
				} else {
					for _, field := range f[3:6] {
						value, err := strconv.ParseUint(field, 10, 64)
						if err != nil {
							result[1] = 0
							break
						}
						result = binary.LittleEndian.AppendUint64(result, value)
					}
				}
			}
			c.Write(result)
			c.Close()
		}
	}()
	return run(in, reply)
}
