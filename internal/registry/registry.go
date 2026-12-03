// Package registry is the single source of truth for an edge node.
//
// One node definition — its interfaces, its tunnels, and the services it
// protects — fans out into every component that needs it: the nftables ruleset,
// the sentry's routes, gate's backends. The point is that they cannot drift.
// Before this, the same hostname lived in three hand-edited files, and a change
// to one that was forgotten in another was a silent misconfiguration.
//
// A service is mapped to components by its protocol:
//
//	minecraft-java  → sentry (admission) → gate (routing) → backends
//	                  firewall accepts the TCP port on input
//	minecraft-bedrock → firewall DNAT of UDP and TCP (NetherNet signaling)
//	tcp, udp          → firewall DNAT straight to the backends
//	                  no sentry, no gate: nothing to terminate
//	http            → Caddy; firewall accepts the TCP port
package registry

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/model"
)

// Node is the complete declarative state of one edge node.
type Node struct {
	// Name identifies the node in logs and generated comments.
	Name string

	// WAN is the internet-facing interface, e.g. "eth0".
	WAN string

	// PublicAddrs are the node's own public addresses. They let a client
	// reach a host-routed service by raw IP: the address appears as the
	// handshake hostname, so it has to be an accepted route rather than a
	// rejected unknown host.
	PublicAddrs []netip.Addr

	// Management controls administrative (SSH) access.
	Management firewall.Management

	// Tunnels are the WireGuard interfaces terminating on this node. Their
	// listen ports are opened on the WAN.
	Tunnels []Tunnel

	// GateProxy is where the sentry forwards admitted minecraft-java traffic. gate
	// runs on loopback behind the sentry.
	GateProxy GateConfig

	// WebPorts are the TCP ports Caddy serves — the management dashboard and
	// ACME. They are opened on the WAN like any local service. Nil defaults to
	// 80 and 443; an explicit empty slice opens none (a node with no public web
	// interface). Kept separate from Services because Caddy is edge
	// infrastructure, not a proxied backend.
	// WebPorts: null means the default (80, 443); an empty list means none.
	// Not omitempty, so the distinction survives a JSON round trip.
	WebPorts []uint16

	// Services are the protected applications.
	Services []model.Service

	// Web is the dashboard site and the shared certificate settings.
	Web Web
}

// EffectiveWebPorts returns the effective Caddy ports: the configured list, or the
// 80/443 default when the field was never set (nil). An explicit empty slice
// is honoured as "no web ports".
func (n Node) EffectiveWebPorts() []uint16 {
	if n.WebPorts == nil {
		return []uint16{80, 443}
	}
	return n.WebPorts
}

// Tunnel is a WireGuard interface on the node.
//
// It carries only non-secret metadata: never a private key. The private key for
// an edged-managed interface lives in the root-only wg-tunnels.json under the
// state dir, because node.json is served to the dashboard over /api/node.
type Tunnel struct {
	Interface  string // wg0
	ListenPort uint16 // public UDP port to accept

	// Address is the interface's own CIDR, e.g. "10.200.1.2/32". Empty for a
	// legacy tunnel that edged does not manage. Kept so a reboot can restore the
	// interface from the stored key.
	Address string `json:",omitempty"`

	// PublicKey is the interface's public key, safe to show — it is what the far
	// (origin) end configures as its peer. Empty for an unmanaged tunnel.
	PublicKey string `json:",omitempty"`
}

// GateConfig describes the gate proxy sitting behind the sentry.
type GateConfig struct {
	// Listen is gate's loopback bind address, e.g. "127.0.0.1:25566".
	Listen string
}

// Validate checks the node for consistency across all the things it renders.
// It reports every problem at once — these are edited in a UI, and one error
// per round-trip is miserable.
func (n Node) Validate() error {
	var errs []error

	if n.WAN == "" {
		errs = append(errs, errors.New("registry: node WAN interface is required"))
	} else if !firewall.ValidInterfaceName(n.WAN) {
		errs = append(errs, fmt.Errorf("registry: node WAN interface %q is not a valid interface name", n.WAN))
	}
	for i, t := range n.Tunnels {
		if !firewall.ValidInterfaceName(t.Interface) {
			errs = append(errs, fmt.Errorf("registry: tunnels[%d] interface %q is not a valid interface name", i, t.Interface))
		}
	}
	if len(n.Management.SSHPorts) == 0 {
		errs = append(errs, errors.New("registry: at least one SSH port is required"))
	}
	for _, p := range n.Management.AdminSources {
		// Same rule as the firewall renderer, so a saved node never blocks apply.
		if !p.IsValid() || p.Addr().Is4In6() {
			errs = append(errs, fmt.Errorf("registry: admin network %s is invalid (write IPv4 ranges as IPv4)", p))
		}
	}

	names := map[string]bool{}
	// Non-host-routed ports: "proto/port" -> service. Host-routed protocols are
	// tracked separately because several of them legitimately share one port.
	ports := map[string]string{}
	// Host-routed listeners: "proto/port" -> the set of hostnames claimed on
	// it, so two host-routed services sharing a port are fine as long as their
	// hostnames do not collide.
	hostRoutedHosts := map[string]map[string]string{}
	// Bedrock's implied TCP signaling forward; dropped where the edge itself
	// uses the port (e.g. Java and Bedrock sharing 25565 with external signaling).
	bedrockTCP := map[string]bool{}
	for i := range n.Services {
		s := &n.Services[i]
		if err := s.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("service %q: %w", s.Name, err))
			continue
		}
		if names[s.Name] {
			errs = append(errs, fmt.Errorf("registry: service name %q is used more than once", s.Name))
		}
		names[s.Name] = true

		// A host-routed service (minecraft-java) needs the sentry, and the
		// sentry needs somewhere to send admitted traffic.
		if s.Enabled && s.Protocol == model.ProtocolMinecraftJava && n.GateProxy.Listen == "" {
			errs = append(errs, fmt.Errorf(
				"service %q is minecraft-java but node has no gate.listen configured", s.Name))
		}

		for _, l := range s.Listen {
			key := fmt.Sprintf("%s/%d", s.Protocol.Network(), l.Port)
			if s.Protocol.HostRouted() {
				// Several host-routed services may share a port — gate
				// disambiguates by hostname. Only a hostname collision is an
				// error, because that would be genuinely ambiguous.
				if hostRoutedHosts[key] == nil {
					hostRoutedHosts[key] = map[string]string{}
				}
				for _, h := range s.Hostnames {
					if other, dup := hostRoutedHosts[key][h]; dup {
						errs = append(errs, fmt.Errorf(
							"registry: services %q and %q both claim hostname %q on %s port %d",
							other, s.Name, h, s.Protocol.Network(), l.Port))
					}
					hostRoutedHosts[key][h] = s.Name
				}
			} else {
				// A forwarded service (Bedrock, voice) owns its port
				// exclusively; the rendered DNAT would be ambiguous otherwise.
				keys := []string{key}
				if s.Enabled && s.Protocol == model.ProtocolMinecraftBedrock {
					k := fmt.Sprintf("tcp/%d", l.Port)
					bedrockTCP[k] = true
					keys = append(keys, k)
				}
				for _, k := range keys {
					if other, dup := ports[k]; dup {
						errs = append(errs, fmt.Errorf(
							"registry: services %q and %q both claim port %s", other, s.Name, k))
					}
					ports[k] = s.Name
				}
			}
		}

		if s.Enabled && !s.Protocol.HostRouted() && len(s.Listen) != 1 {
			errs = append(errs, fmt.Errorf("service %q: a forwarded service needs exactly one listen port, has %d", s.Name, len(s.Listen)))
		}

		// A forwarded service is DNAT'd straight to its backends, and nftables
		// can only DNAT to an address. A DNS name there is a configuration
		// error that would fail at apply time with a cryptic message.
		if s.Enabled && !s.Protocol.HostRouted() {
			for _, e := range s.Endpoints {
				if _, err := netip.ParseAddr(e.Host); err != nil {
					errs = append(errs, fmt.Errorf(
						"service %q endpoint %q: %s backends must be IP addresses, got %q",
						s.Name, e.Name, s.Protocol, e.Host))
				}
			}
		}
	}
	// A forwarded TCP port would divert sshd, Caddy or a host-routed listener.
	for k, name := range ports {
		if bedrockTCP[k] {
			continue
		}
		if _, dup := hostRoutedHosts[k]; dup || n.localTCP()[k] {
			errs = append(errs, fmt.Errorf("registry: service %q forwards port %s, which the edge itself uses", name, k))
		}
	}
	for _, a := range n.PublicAddrs {
		if a.Zone() != "" {
			errs = append(errs, fmt.Errorf("registry: public address %s must not carry a zone", a))
		}
	}
	errs = append(errs, n.Web.validate(n.Services)...)

	// A tunnel's listen port is opened as a local port; a UDP service on the
	// same port would be DNAT'd away from it, so the tunnel would never answer.
	for _, t := range n.Tunnels {
		if other, dup := ports[fmt.Sprintf("udp/%d", t.ListenPort)]; dup {
			errs = append(errs, fmt.Errorf("registry: tunnel %q and service %q both claim udp port %d", t.Interface, other, t.ListenPort))
		}
	}

	return errors.Join(errs...)
}

// enabledServices returns the enabled services in a stable order, so every
// rendered artifact is deterministic and diffable.
func (n Node) enabledServices() []model.Service {
	var out []model.Service
	for _, s := range n.Services {
		if s.Enabled {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// localTCP is the set of "tcp/<port>" keys sshd and Caddy listen on.
func (n Node) localTCP() map[string]bool {
	m := map[string]bool{}
	for _, p := range n.Management.SSHPorts {
		m[fmt.Sprintf("tcp/%d", p)] = true
	}
	for _, p := range n.EffectiveWebPorts() {
		m[fmt.Sprintf("tcp/%d", p)] = true
	}
	return m
}
