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
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func Root() (string, error) {
	dir, e := os.UserCacheDir()
	if e != nil {
		return "", e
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
	host, e := os.Hostname()
	if e != nil || !strings.EqualFold(host, "ZAKOPW-LAB") {
		return Offline, errors.New("guest only")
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
	for i, v := range verbs {
		if action != v {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, e := winio.DialPipeContext(ctx, name)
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
		var b [2]byte
		if _, e = io.ReadFull(c, b[:]); e != nil {
			return Offline, e
		}
		state := "disconnected"
		if b[0] == 1 {
			state = "connected"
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
// Closing the window never sends quit or tears down a session.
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
			c.SetDeadline(time.Now().Add(45 * time.Second))
			if _, e = fmt.Fprintln(cmd, action); e != nil {
				c.Close()
				return
			}
			f, ok := <-answers
			if !ok || f[1] != action {
				c.Close()
				return
			}
			result := make([]byte, 2)
			if f[2] == "connected" {
				result[0] = 1
			}
			if f[0] == "OK" {
				result[1] = 1
			}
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
