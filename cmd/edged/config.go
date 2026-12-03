package main

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/netutil"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// neverBlockPrefixes builds the list of prefixes the proposal engine must never
// block, whatever the traffic analysis concludes. Getting a source onto this
// list is the last line of defence against the analyzer proposing — or, if
// autonomy is ever enabled, applying — a block that would cut off the node
// itself, the backends behind the tunnel, or the operator.
//
// The base list is defensive on purpose: loopback, every private and link-local
// range (real attack traffic arrives from public addresses on the WAN, so a
// private source hitting the filter is a sign of a mistake, not an attack), plus
// the node's own public addresses and the admin networks from the config. extra
// carries anything an operator adds with --never-block, e.g. the tunnel peer's
// public endpoint.
func neverBlockPrefixes(node registry.Node, extra []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
	for _, a := range node.PublicAddrs {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	out = append(out, node.Management.AdminSources...)
	out = append(out, extra...)
	return out
}

// parsePrefixList parses a comma-separated list of CIDR prefixes or bare
// addresses (a bare address becoming a host route), for the --never-block flag.
func parsePrefixList(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range splitComma(s) {
		p, err := netip.ParsePrefix(part)
		if err != nil {
			a, aerr := netip.ParseAddr(part)
			if aerr != nil {
				return nil, aerr
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p, err = netutil.NormalizePrefix(p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			part := s[start:i]
			// trim surrounding spaces
			for len(part) > 0 && part[0] == ' ' {
				part = part[1:]
			}
			for len(part) > 0 && part[len(part)-1] == ' ' {
				part = part[:len(part)-1]
			}
			if part != "" {
				out = append(out, part)
			}
			start = i + 1
		}
	}
	return out
}

// seedNode is the node configuration a fresh install starts from: no services
// or tunnels, the WAN and its public addresses taken from the host, and SSH
// open so the firewall never fences off the operator on first render. On an
// existing install the stored config is loaded instead and this is ignored.
func seedNode() registry.Node {
	name, _ := os.Hostname()
	if name == "" {
		name = "edge-node"
	}
	wan := "eth0"
	if f, err := os.Open("/proc/net/route"); err == nil {
		if w := defaultRouteIface(f); w != "" {
			wan = w
		}
		f.Close()
	}
	return registry.Node{
		Name:        name,
		WAN:         wan,
		PublicAddrs: publicAddrs(wan),
		Management: firewall.Management{
			SSHPorts: []uint16{22},
			OpenSSH:  true, // never fence off SSH on a fresh node
		},
		GateProxy: registry.GateConfig{Listen: "127.0.0.1:25566"},
	}
}

// defaultRouteIface returns the interface of the IPv4 default route from a
// /proc/net/route listing, or "".
func defaultRouteIface(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" && firewall.ValidInterfaceName(f[0]) {
			return f[0]
		}
	}
	return ""
}

// publicAddrs lists the public unicast addresses on iface. Behind NAT there
// are none; the operator adds the public one in the dashboard.
func publicAddrs(iface string) []netip.Addr {
	cgnat := netip.MustParsePrefix("100.64.0.0/10") // RFC 6598, not reachable from outside
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	addrs, _ := ifi.Addrs()
	var out []netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if ip = ip.Unmap(); ok && ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip) {
			out = append(out, ip)
		}
	}
	return out
}
