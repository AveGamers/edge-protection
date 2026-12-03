// Package firewall renders and applies the edge's nftables ruleset from a
// declarative model.
//
// Two hard rules shape everything here:
//
//   - We touch only our own tables. The ruleset on a live edge also carries
//     fail2ban's dynamically managed table, and a `flush ruleset` would take
//     it — and every active ban — with it. This package deletes and recreates
//     only edge_filter and edge_nat, in one transaction, and never flushes.
//
//   - An apply that cuts the control connection must roll itself back. A bad
//     rule that drops your own SSH is the classic way to lock yourself out of
//     a box you are in the middle of configuring.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

// Table names owned by this package. Chosen distinctly so they never collide
// with hand-written tables or fail2ban's f2b-table.
const (
	TableFilter = "edge_filter"
	TableNAT    = "edge_nat"
)

// Config is the declarative firewall model. Everything the renderer emits is
// derived from it; there is no hidden state.
type Config struct {
	// WAN is the internet-facing interface, e.g. "eth0".
	WAN string

	// Management controls administrative access.
	Management Management

	// LocalTCP and LocalUDP are ports the edge itself listens on: the sentry,
	// Caddy, the WireGuard endpoint. They are accepted on input; nothing is
	// forwarded.
	LocalTCP []Port
	LocalUDP []Port

	// Forwards are services DNAT'd to a backend, typically over a tunnel.
	// This is how Bedrock, voice and plain TCP/UDP reach their origins without
	// a userspace proxy in the path.
	Forwards []Forward

	// AllowICMP permits ping and the ICMPv6 that IPv6 cannot function without
	// (neighbour discovery, packet-too-big). Off would break Path MTU
	// Discovery, which breaks large packets in ways that are miserable to
	// debug — so it defaults on.
	AllowICMP bool
}

// Management describes administrative reachability.
type Management struct {
	// SSHPorts are the TCP ports sshd listens on.
	SSHPorts []uint16

	// AdminSources are the administrator's networks. They serve two purposes:
	// restricting SSH (unless OpenSSH overrides it) and marking addresses the
	// sentry must never push to the blocklist. Keeping them set even with open
	// SSH is deliberate — the admin's own IP should never be auto-blocked.
	AdminSources []netip.Prefix

	// OpenSSH keeps SSH reachable from anywhere even when AdminSources is set,
	// so the admin networks can still act as a never-block list without also
	// locking SSH down. With no AdminSources, SSH is open regardless.
	OpenSSH bool
}

// Port is a service port with a human label for the generated comment. The
// label is why the rendered ruleset is readable instead of a wall of numbers.
type Port struct {
	Number uint16
	Label  string
}

// Forward is a UDP (or, with TCP set, TCP) service DNAT'd to one or more backends.
//
// A service may carry several backends of each address family. IPv4 clients
// are balanced across the IPv4 backends and IPv6 clients across the IPv6 ones,
// each family independently — so once the origins have native IPv6, an IPv6
// player reaches an IPv6 backend directly, no NAT64 required. A family with no
// backend simply drops (nothing to send it to), which is honest rather than a
// silent blackhole.
type Forward struct {
	// Name labels the rule in the output.
	Name string

	// Port is the public port on the WAN interface.
	Port uint16

	// TCP forwards TCP instead of UDP.
	TCP bool

	// Backends are the DNAT targets. At least one is required.
	Backends []Backend
}

// Backend is one DNAT target for a Forward.
type Backend struct {
	// Addr is the backend address. Its family selects which client traffic it
	// serves.
	Addr netip.Addr

	// Port is the backend port. Zero means "same as the service port", which
	// is the usual case.
	Port uint16

	// Weight biases load balancing; a backend of weight 2 receives roughly
	// twice the share of one of weight 1. Zero is treated as 1.
	Weight int

	// Egress is the interface traffic to this backend leaves through, e.g.
	// "wg0". Empty means normal routing — the transport: direct case from
	// ADR 0003. It drives the forward-chain rules, not the DNAT itself.
	Egress string
}

// port returns the effective backend port.
func (b Backend) port(service uint16) uint16 {
	if b.Port != 0 {
		return b.Port
	}
	return service
}

// weight returns the effective weight, never below 1.
func (b Backend) weight() int {
	if b.Weight < 1 {
		return 1
	}
	return b.Weight
}

// maxLoadBalanceSlots caps the weight-expanded backend map. A player is hashed
// to a slot, so the slot count only needs to be large enough to express the
// weight ratios — not to be precise. The cap stops a fat-fingered weight from
// generating a map with thousands of entries.
const maxLoadBalanceSlots = 128

// interfaceNameRE matches Linux interface names (IFNAMSIZ-1 chars). Names are
// interpolated into the nft script, so anything else is rejected outright.
var interfaceNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// ValidInterfaceName reports whether name is safe to use as an interface name.
func ValidInterfaceName(name string) bool { return interfaceNameRE.MatchString(name) }

// Validate checks the model for the mistakes that would produce a broken or
// dangerous ruleset. It reports all of them at once.
func (c Config) Validate() error {
	var errs []error

	if c.WAN == "" {
		errs = append(errs, errors.New("firewall: WAN interface must be set"))
	} else if !ValidInterfaceName(c.WAN) {
		errs = append(errs, fmt.Errorf("firewall: WAN interface %q is not a valid interface name", c.WAN))
	}
	if len(c.Management.SSHPorts) == 0 {
		// Rendering a drop-policy ruleset with no way back in is how you turn
		// a config change into a support ticket at the data centre.
		errs = append(errs, errors.New(
			"firewall: no SSH port configured; this would render the box unreachable"))
	}
	// A management port opened as a plain local service would bypass the
	// admin-source restriction, so management ports are reserved.
	ssh := map[uint16]bool{}
	for _, p := range c.Management.SSHPorts {
		ssh[p] = true
	}
	local := map[uint16]bool{}
	for _, p := range c.LocalTCP {
		if ssh[p.Number] {
			errs = append(errs, fmt.Errorf("firewall: TCP port %d is a management port and cannot be opened as a service", p.Number))
		}
		local[p.Number] = true
	}
	for i, p := range c.Management.AdminSources {
		if !p.IsValid() || p.Addr().Is4In6() {
			errs = append(errs, fmt.Errorf("firewall: management.adminSources[%d] is invalid (write IPv4 ranges as IPv4)", i))
		}
	}

	type key struct {
		port uint16
		tcp  bool
	}
	seen := map[key]int{}
	for i, f := range c.Forwards {
		// A DNAT'd TCP port would divert traffic from a local listener or sshd.
		if f.TCP && (ssh[f.Port] || local[f.Port]) {
			errs = append(errs, fmt.Errorf("firewall: forwards[%d] (%s) claims TCP port %d, which the edge itself uses", i, f.Name, f.Port))
		}
		if f.Port == 0 {
			errs = append(errs, fmt.Errorf("firewall: forwards[%d] (%s) has no port", i, f.Name))
		}
		if len(f.Backends) == 0 {
			errs = append(errs, fmt.Errorf("firewall: forwards[%d] (%s) has no backends", i, f.Name))
		}
		var weightSum int
		for j, b := range f.Backends {
			if b.Egress != "" && !ValidInterfaceName(b.Egress) {
				errs = append(errs, fmt.Errorf(
					"firewall: forwards[%d].backends[%d] (%s) has an invalid egress interface", i, j, f.Name))
			}
			if !b.Addr.IsValid() {
				errs = append(errs, fmt.Errorf(
					"firewall: forwards[%d].backends[%d] (%s) has an invalid address", i, j, f.Name))
			}
			weightSum += b.weight()
		}
		if weightSum > maxLoadBalanceSlots {
			errs = append(errs, fmt.Errorf(
				"firewall: forwards[%d] (%s) weights sum to %d, exceeding the %d-slot limit",
				i, f.Name, weightSum, maxLoadBalanceSlots))
		}
		k := key{f.Port, f.TCP}
		if prev, dup := seen[k]; dup {
			errs = append(errs, fmt.Errorf(
				"firewall: forwards[%d] and forwards[%d] both claim %s port %d",
				prev, i, f.proto(), f.Port))
		}
		seen[k] = i
	}

	return errors.Join(errs...)
}

// backendsByFamily splits a forward's backends into IPv4 and IPv6, weight
// order preserved. Each family is balanced independently.
// HasIPv6Backends reports whether a forward DNATs to an IPv6 backend, which
// needs IPv6 forwarding in the kernel.
func (c Config) HasIPv6Backends() bool {
	for _, f := range c.Forwards {
		if _, v6 := f.backendsByFamily(); len(v6) > 0 {
			return true
		}
	}
	return false
}

func (f Forward) backendsByFamily() (v4, v6 []Backend) {
	for _, b := range f.Backends {
		if b.Addr.Is4() {
			v4 = append(v4, b)
		} else {
			v6 = append(v6, b)
		}
	}
	return v4, v6
}

// proto is the nft keyword for the forward's L4 protocol.
func (f Forward) proto() string {
	if f.TCP {
		return "tcp"
	}
	return "udp"
}

// egressPorts returns, per egress interface, the set of service ports of one
// protocol whose backends leave through it. The forward chain needs one accept
// per interface.
func (c Config) egressPorts(proto string) map[string]map[uint16]bool {
	m := map[string]map[uint16]bool{}
	for _, f := range c.Forwards {
		if f.proto() != proto {
			continue
		}
		for _, b := range f.Backends {
			if m[b.Egress] == nil {
				m[b.Egress] = map[uint16]bool{}
			}
			m[b.Egress][f.Port] = true
		}
	}
	return m
}

// DefaultConfig returns a minimal known-good model (SSH, Java, WireGuard), so a fresh
// install reproduces the known-good ruleset before anything is customised.
func DefaultConfig(wan string) Config {
	return Config{
		WAN:       wan,
		AllowICMP: true,
		Management: Management{
			SSHPorts: []uint16{22},
		},
		LocalTCP: []Port{
			{25565, "minecraft-java (sentry)"},
		},
		LocalUDP: []Port{
			{1551, "wireguard"},
		},
	}
}
