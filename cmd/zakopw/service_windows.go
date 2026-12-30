package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"
	"zakopw/internal/driver"
	"zakopw/internal/layout"
	"zakopw/internal/routes"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

var serviceExe = layout.Service()

// Install and remove only this exact lab binary and one local user.
// The guest provisioner protects C:\Lab before service registration.
func serviceCommand(action, owner string) error {
	if !layout.ControllerAllowed() || (layout.Pilot && action != "msi-service") {
		return errors.New("unexpected service context")
	}
	var product string
	if action == "msi-service" {
		if layout.Root() == layout.Legacy {
			return errors.New("expected installed service")
		}
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\zakopW\Network`, registry.QUERY_VALUE)
		if err != nil {
			return err
		}
		defer key.Close()
		owner, _, err = key.GetStringValue("OwnerSID")
		if err != nil {
			return err
		}
		var kind uint32
		product, kind, err = key.GetStringValue("ProductCode")
		if err != nil || kind != registry.SZ {
			return driver.Unverified
		}
		if !layout.Portable {
			if err = driver.ValidateOwned(product); err != nil {
				return err
			}
		}
		action = "lab-service"
	} else if layout.Root() != layout.Legacy {
		return errors.New("MSI owns service registration")
	}
	sid, e := windows.StringToSid(owner)
	if e != nil || !strings.HasPrefix(owner, "S-1-5-21-") || sid.String() != owner {
		return errors.New("invalid owner")
	}
	if action == "lab-service" {
		// SCM does not provide a console. Native children inherit only a
		// valid null stream, never an invalid handle or a profile log.
		null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer null.Close()
		os.Stdin, os.Stdout, os.Stderr = null, null, null
		return svc.Run(desk.ServiceName, &networkService{owner: owner, product: product})
	}
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	if action == "lab-install-service" {
		s, e := m.CreateService(desk.ServiceName, serviceExe, mgr.Config{DisplayName: "zakopW Network (Lab)", StartType: mgr.StartManual, ErrorControl: mgr.ErrorNormal}, "lab-service", owner)
		if e != nil {
			return e
		}
		return s.Close()
	}
	if action != "lab-remove-service" {
		return errors.New("unknown service command")
	}
	s, e := m.OpenService(desk.ServiceName)
	if e != nil {
		return e
	}
	defer s.Close()
	cfg, e := s.Config()
	if e != nil || !strings.EqualFold(cfg.BinaryPathName, serviceExe+" lab-service "+owner) {
		return errors.New("different service registration")
	}
	st, e := s.Query()
	if e != nil || st.State != svc.Stopped {
		return errors.New("stop service first")
	}
	return s.Delete()
}

type networkService struct{ owner, product string }

func (n *networkService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	return serviceLoop(requests, changes, func(ctx context.Context, ready chan struct{}) error {
		host := &desk.Service{Owner: n.owner, Ready: ready}
		ctx = context.WithValue(ctx, ownerKey{}, n.owner)
		return controller(ctx, serviceExe, "", true, host, n.product)
	})
}

func serviceLoop(requests <-chan svc.ChangeRequest, changes chan<- svc.Status, run func(context.Context, chan struct{}) error) (bool, uint32) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	status := svc.Status{State: svc.StartPending, WaitHint: 30000}
	changes <- status
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- run(ctx, ready) }()
	progress := time.NewTicker(3 * time.Second)
	defer progress.Stop()
	for {
		select {
		case <-ready:
			ready = nil
			if ctx.Err() == nil {
				status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				changes <- status
			}
		case r, ok := <-requests:
			if !ok || r.Cmd == svc.Stop || r.Cmd == svc.Shutdown {
				status = svc.Status{State: svc.StopPending, WaitHint: 30000}
				stop()
				if !ok {
					requests = nil
				}
			}
			changes <- status
		case <-progress.C:
			if status.State != svc.Running {
				status.CheckPoint++
				changes <- status
			}
		case e := <-done:
			if e != nil || ctx.Err() == nil {
				return true, 1
			}
			return false, 0
		}
	}
}

func servicePlan(ctx context.Context, a *desk.Activation) (policy.Plan, error) {
	return servicePlanFor(ctx, a, routes.Uplink().Resolver)
}
func servicePlanFor(ctx context.Context, a *desk.Activation, dns netip.Addr) (policy.Plan, error) {
	if !dns.IsValid() {
		return policy.Plan{}, desk.ErrUplink
	}
	if !a.ValidServers() {
		return policy.Plan{}, errors.New("invalid service activation")
	}
	query, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	compile := func(ep netip.AddrPort, out policy.Object) (policy.Plan, error) {
		cfg := policy.Config{LAN: a.LAN, DNS: a.DNS, Mode: "selective", Resolver: dns, Server: ep, Rules: a.Rules, DomainSyntax: policy.DomainSyntax}
		if a.Mode == "global" {
			cfg.Mode, cfg.Rules = "global", nil
			bypass, err := a.GlobalBypass.WithRussiaDomains(a.RussiaDomains)
			if err != nil {
				return policy.Plan{}, err
			}
			cfg.GlobalBypass = bypass
		}
		p, e := policy.Compile(cfg)
		if e != nil {
			return policy.Plan{}, e
		}
		p.Proxy = out
		return p, nil
	}
	plan, err := compiledProfile(query, a.Server, compile)
	if err != nil {
		return policy.Plan{}, err
	}
	for _, id := range policy.ConnectionIDs(plan.Rules) {
		other, err := compiledProfile(query, a.Connections[id], compile)
		if err != nil {
			return policy.Plan{}, err
		}
		plan.RuleProxies = append(plan.RuleProxies, policy.RuleProxy{
			Connection: id, Server: other.Server, Proxy: other.Proxy, Balance: other.Balance,
		})
		plan.Downloads = append(plan.Downloads, other.Downloads...)
	}
	return plan, nil
}
