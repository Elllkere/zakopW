package desk

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

const ServiceName = "ZakopWNetwork"
const servicePipe = `\\.\pipe\zakopW-network-` + layout.PipeVersion
const maxActivation = 2 << 20

// The service never opens the user's database or accepts an executable,
// a configuration filename, a raw xray object or a subscription URL.
type Activation struct {
	RussiaDomains []string            `json:",omitzero"`
	GlobalBypass  policy.GlobalBypass `json:",omitzero"`
	LAN           policy.LANProxy     `json:",omitzero"`
	DNS           policy.DNSSettings  `json:",omitzero"`
	Mode          string              `json:",omitempty"`
	Server        profiles.Server
	Rules         []policy.Rule
	Connections   map[string]profiles.Server `json:",omitempty"`
}

func CatalogActivation(path, mode string, rules []policy.Rule, advanced bool) (*Activation, error) {
	if mode == "global" {
		rules = nil
	}
	active := policy.RoutingRules(rules, advanced)
	main, servers, err := profiles.RoutingServers(path, policy.ConnectionIDs(active))
	if err != nil {
		return nil, err
	}
	for i := range active {
		r := &active[i]
		if r.Connection == "" {
			continue
		}
		if r.Connection == main.ID {
			r.Connection = ""
		} else if _, ok := servers[r.Connection]; !ok {
			// A stale binding must still win in its original position.
			r.Action, r.Connection = "block", ""
		}
	}
	main.Label, main.ID = "", ""
	return &Activation{Mode: mode, Server: main, Rules: active, Connections: servers}, nil
}

func (a *Activation) ValidServers() bool {
	if !a.ValidMode() || len(a.Rules) > 512 || !a.Server.ValidForService() {
		return false
	}
	ids := policy.ConnectionIDs(policy.ActiveRules(a.Rules))
	if len(ids) != len(a.Connections) {
		return false
	}
	for _, id := range ids {
		if !a.Connections[id].ValidForService() {
			return false
		}
	}
	return true
}

func servicePID() (uint32, error) {
	if ControlDisabled() {
		return 0, errors.New("service control disabled")
	}
	scm, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return 0, e
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(ServiceName)
	h, e := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if e != nil {
		return 0, e
	}
	s := mgr.Service{Handle: h}
	defer s.Close()
	st, e := s.Query()
	if e != nil {
		return 0, e
	}
	if st.State != svc.Running || st.ProcessId == 0 {
		return 0, errors.New("service unavailable")
	}
	return st.ProcessId, nil
}

func dialService(ctx context.Context, pid uint32) (net.Conn, error) {
	if ControlDisabled() {
		return nil, errors.New("service control disabled")
	}
	// Generic write includes FILE_CREATE_PIPE_INSTANCE. Request only data
	// and attribute rights, without the right to create a competing server.
	c, e := winio.DialPipeAccess(ctx, servicePipe, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
	if e != nil {
		return nil, e
	}
	f, ok := c.(interface{ Fd() uintptr })
	var actual uint32
	if !ok || windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &actual) != nil || actual != pid || pid == 0 {
		c.Close()
		return nil, errors.New("unexpected service process")
	}
	// Check again after opening in case Windows restarted the service.
	if current, e := servicePID(); e != nil || current != actual {
		c.Close()
		return nil, errors.New("service changed")
	}
	return c, nil
}

func (a *Activation) SetGlobalBypass(g policy.GlobalBypass) {
	if a.Mode == "global" {
		a.GlobalBypass = g.Active()
		if !g.RussiaDisabled {
			a.RussiaDomains = policy.RussiaDomains()
		} else {
			a.RussiaDomains = nil
		}
	}
}

func (a *Activation) ValidMode() bool {
	if a == nil || a.Rules == nil || !a.DNS.Valid() || a.LAN.Validate() != nil {
		return false
	}
	if a.Mode == "global" {
		return len(a.Rules) == 0 && len(a.GlobalBypass.Rules) <= 512 && len(a.RussiaDomains) <= 512
	}
	return (a.Mode == "" || a.Mode == "selective") && !a.GlobalBypass.RussiaDisabled && len(a.GlobalBypass.Rules) == 0 && a.RussiaDomains == nil
}

func encodeActivation(a *Activation) ([]byte, error) {
	if !a.ValidMode() {
		return nil, errors.New("missing activation")
	}
	b, e := json.Marshal(a)
	if e != nil || len(b) > maxActivation {
		return nil, errors.New("invalid or oversized activation")
	}
	return b, nil
}
func receiveActivation(r io.Reader) (*Activation, error) {
	var n uint32
	if binary.Read(r, binary.LittleEndian, &n) != nil || n == 0 || n > maxActivation {
		return nil, errors.New("invalid activation length")
	}
	b := make([]byte, n)
	defer clear(b)
	if _, e := io.ReadFull(r, b); e != nil {
		return nil, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var a Activation
	if d.Decode(&a) != nil || d.Decode(new(any)) != io.EOF || !a.ValidServers() {
		return nil, errors.New("invalid activation")
	}
	return &a, nil
}

// SCM sets the account SID at installation. The existing serial command
// loop consumes the snapshot for exactly one connect/reload transaction.
type Service struct {
	Owner   string
	Ready   chan struct{}
	pending atomic.Pointer[Activation]
}

func (s *Service) Take() *Activation { return s.pending.Swap(nil) }
func (s *Service) Serve(ctx context.Context, run func(io.Reader, io.Writer) error) error {
	sid, e := windows.StringToSid(s.Owner)
	if e != nil || sid.String() != s.Owner {
		return errors.New("invalid owner")
	}
	acl := "D:P(A;;GA;;;SY)(A;;0x12008b;;;" + s.Owner + ")"
	l, e := winio.ListenPipe(servicePipe, &winio.PipeConfig{SecurityDescriptor: acl})
	if e != nil {
		return e
	}
	close(s.Ready)
	return serveRequests(ctx, l, run, s)
}

func sendActivation(c net.Conn, payload []byte) error {
	c.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if e := binary.Write(c, binary.LittleEndian, uint32(len(payload))); e != nil {
		return e
	}
	_, e := io.Copy(c, bytes.NewReader(payload))
	return e
}
