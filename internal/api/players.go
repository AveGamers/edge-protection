package api

import (
	"time"

	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/proxy/minecraft"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// ServicePlayerCounter counts online players by status-pinging the Minecraft
// Java services through gate.
//
// It pings gate rather than the origins directly, using each service's first
// hostname as the routing key — exactly the path a real client takes — so the
// number reflects what players actually reach, and the cached status on the
// edge answers most pings without touching the backend.
type ServicePlayerCounter struct {
	// Registry provides the current service list.
	Registry RegistryService
	// GateAddr is where gate listens, e.g. 127.0.0.1:25566.
	GateAddr string
	// Timeout bounds each ping.
	Timeout time.Duration
}

// Players implements PlayerCounter.
func (c *ServicePlayerCounter) Players() (PlayerCount, error) {
	if c.Registry == nil {
		return PlayerCount{}, nil
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	node := c.Registry.Node()
	var pc PlayerCount

	for _, svc := range node.Services {
		if !svc.Enabled || svc.Protocol != model.ProtocolMinecraftJava {
			continue
		}
		host := serviceHost(svc)
		if host == "" {
			continue
		}
		sp := ServicePlayers{Name: svc.Name}
		status, err := minecraft.StatusPing(c.GateAddr, host, timeout)
		if err == nil {
			sp.Reachable = true
			sp.Online = status.Online
			sp.Max = status.Max
			pc.Online += status.Online
			pc.Max += status.Max
		}
		pc.Services = append(pc.Services, sp)
	}
	return pc, nil
}

// serviceHost returns a routable hostname for the service: the first concrete
// (non-wildcard) hostname, which is what the ping uses as its routing key.
func serviceHost(svc model.Service) string {
	for _, h := range svc.Hostnames {
		if h != "" && h[0] != '*' {
			return h
		}
	}
	if len(svc.Hostnames) > 0 {
		return svc.Hostnames[0]
	}
	return ""
}

// compile-time assertion that the registry type satisfies the interface.
var _ RegistryService = (*registry.NodeStore)(nil)
