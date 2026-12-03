package registry

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/proxy"
)

// Firewall renders the nftables model for the node.
//
// Host-routed TCP services are accepted on input — the sentry or Caddy listens
// on them. Everything else becomes a DNAT forward straight to its backends.
// Bedrock is forwarded on TCP too: NetherNet's built-in signaling listens on
// TCP on the same port as the UDP gameplay.
func (n Node) Firewall() (firewall.Config, error) {
	if err := n.Validate(); err != nil {
		return firewall.Config{}, err
	}

	fw := firewall.Config{
		WAN:        n.WAN,
		Management: n.Management,
		AllowICMP:  true,
	}

	// WireGuard listen ports.
	for _, t := range n.Tunnels {
		fw.LocalUDP = append(fw.LocalUDP, firewall.Port{
			Number: t.ListenPort,
			Label:  "wireguard " + t.Interface,
		})
	}

	// Caddy's ports (dashboard + ACME). Opened on the WAN like any local
	// service; without these a firewall apply would close the management
	// interface and break certificate renewal.
	for _, p := range n.EffectiveWebPorts() {
		fw.LocalTCP = append(fw.LocalTCP, firewall.Port{Number: p, Label: "web (caddy)"})
	}

	// Several host-routed services can share one TCP port (they differ by
	// hostname, and gate disambiguates), so the accepted ports are de-duplicated
	// — otherwise the ruleset would carry identical accept lines.
	tcpSeen := map[uint16]bool{}
	local := n.localTCP()
	for _, s := range n.enabledServices() {
		if s.Protocol.HostRouted() {
			for _, l := range s.Listen {
				local[fmt.Sprintf("tcp/%d", l.Port)] = true
			}
		}
	}
	for _, s := range n.enabledServices() {
		if s.Protocol.HostRouted() {
			for _, l := range s.Listen {
				if tcpSeen[l.Port] {
					continue
				}
				tcpSeen[l.Port] = true
				fw.LocalTCP = append(fw.LocalTCP, firewall.Port{
					Number: l.Port,
					Label:  s.Protocol.String(),
				})
			}
			continue
		}
		f, err := forward(s)
		if err != nil {
			return firewall.Config{}, err
		}
		f.TCP = s.Protocol.Network() == "tcp"
		fw.Forwards = append(fw.Forwards, f)
		if s.Protocol == model.ProtocolMinecraftBedrock && !local[fmt.Sprintf("tcp/%d", f.Port)] {
			f.TCP = true
			fw.Forwards = append(fw.Forwards, f)
		}
	}

	// Validate the composed model too: mapping is where a mistake in the
	// registry becomes a mistake in the ruleset, so catch it before rendering.
	if err := fw.Validate(); err != nil {
		return firewall.Config{}, fmt.Errorf("registry: rendered firewall is invalid: %w", err)
	}
	return fw, nil
}

// forward maps a forwarded service to a firewall Forward, one backend per endpoint.
func forward(s model.Service) (firewall.Forward, error) {
	if len(s.Listen) != 1 {
		return firewall.Forward{}, fmt.Errorf(
			"service %q: a forwarded service needs exactly one listen port, has %d",
			s.Name, len(s.Listen))
	}
	f := firewall.Forward{Name: s.Name, Port: s.Listen[0].Port}

	for _, e := range s.Endpoints {
		addr, err := netip.ParseAddr(e.Host)
		if err != nil {
			return firewall.Forward{}, fmt.Errorf(
				"service %q endpoint %q: %w", s.Name, e.Name, err)
		}
		egress := ""
		if e.Transport == model.TransportWireGuard {
			egress = e.Tunnel
		}
		f.Backends = append(f.Backends, firewall.Backend{
			Addr:   addr,
			Port:   e.Port,
			Weight: e.Weight,
			Egress: egress,
		})
	}
	return f, nil
}

// Sentry renders the edge-sentry configuration.
//
// Only host-routed TCP protocols pass through the sentry — currently
// minecraft-java. Each such service becomes one route whose hostnames are the
// service's own names plus the node's public addresses (so a raw-IP connection
// is a known route, not a rejected unknown host), all pointing at gate. gate,
// not the sentry, then chooses the real backend.
func (n Node) Sentry() (proxy.FileConfig, error) {
	if err := n.Validate(); err != nil {
		return proxy.FileConfig{}, err
	}

	var fc proxy.FileConfig
	fc.Listen = "[::]:25565"

	// Sensible defaults; the operator can still override the file. These match
	// what the live edge runs.
	fc.Timeouts.Handshake = defaultHandshake
	fc.Timeouts.Backend = defaultBackend
	fc.Timeouts.Session = defaultSession
	fc.Limits.StatusRate = 2
	fc.Limits.StatusBurst = 20
	fc.Limits.LoginRate = 1
	fc.Limits.LoginBurst = 10
	fc.Limits.MaxPerSource = 32
	fc.StatusCache.TTL = defaultStatusTTL
	fc.StatusCache.StaleFor = defaultStatusStale
	fc.Blocking.Enabled = true
	fc.Blocking.After = 20
	fc.Blocking.For = defaultBlockFor
	fc.Blocking.PinPath = "/sys/fs/bpf/edge-protection"
	// Prometheus scrapes the XDP + sentry counters here (job "edge"). Without
	// this the exporter never binds and those dashboards stay empty.
	fc.Metrics = "127.0.0.1:9101"
	fc.LogLevel = "info"

	// Never block the management sources: locking the admin out of the box
	// they run is worse than anything the blocklist prevents. This is the
	// programmatic form of the lesson from the cutover self-lockout.
	for _, p := range n.Management.AdminSources {
		fc.Blocking.NeverBlock = append(fc.Blocking.NeverBlock, p.String())
	}

	// Routes to gate are aggregated, not one per service: all host-routed
	// services share the single sentry listener, and gate does the
	// per-hostname backend selection. Services are split only by offline
	// message, which the sentry shows when gate sends nothing back. The node's
	// own addresses go into the route without a message, so a raw-IP
	// connection is a known route rather than a rejected unknown host — but
	// only when there is a Java service to route them to.
	byMessage := map[string][]string{}
	seen := map[string]bool{}
	add := func(msg, h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			byMessage[msg] = append(byMessage[msg], h)
		}
	}
	hasJava := false
	for _, s := range n.enabledServices() {
		if s.Protocol != model.ProtocolMinecraftJava {
			continue
		}
		hasJava = true
		for _, h := range s.Hostnames {
			add(s.OfflineMessage, h)
		}
	}
	if hasJava {
		for _, a := range n.PublicAddrs {
			add("", a.String())
		}
	}

	msgs := make([]string, 0, len(byMessage))
	for m := range byMessage {
		msgs = append(msgs, m)
	}
	sort.Strings(msgs) // "" first
	for _, m := range msgs {
		hosts := byMessage[m]
		sort.Strings(hosts)
		fc.Routes = append(fc.Routes, proxy.FileRoute{
			Hosts:          hosts,
			Backend:        n.GateProxy.Listen,
			ProxyProtocol:  true,
			OfflineMessage: m,
		})
	}
	return fc, nil
}

// Gate renders gate's Lite-mode configuration.
//
// This is where the real backend selection lives. The sentry hands gate a
// clean, admitted connection; gate matches the hostname and forwards to the
// origin. Backends carry the endpoint's own proxyProtocol setting so the
// origin still sees the real client address the sentry passed through.
func (n Node) Gate() (GateFile, error) {
	if err := n.Validate(); err != nil {
		return GateFile{}, err
	}

	gf := GateFile{}
	gf.Config.Bind = n.GateProxy.Listen
	gf.Config.Lite.Enabled = true
	// Inbound PROXY protocol: the sentry always prefixes a header, and gate
	// must trust it. Safe because gate only ever listens on loopback.
	gf.Config.Lite.Routes = nil
	gf.Config.ProxyProtocol = true
	gf.Config.ConnectionTimeout = "5s"
	gf.Config.ReadTimeout = "30s"

	for _, s := range n.enabledServices() {
		if s.Protocol != model.ProtocolMinecraftJava {
			continue
		}
		gf.Config.Lite.Routes = append(gf.Config.Lite.Routes, gateRoutes(s)...)
	}
	// Gate refuses to start without a route, and the sentry forwards nothing
	// to it without a Java service, so a route to a name that never exists
	// keeps it idle instead of crash-looping.
	if len(gf.Config.Lite.Routes) == 0 {
		gf.Config.Lite.Routes = []GateRoute{{Host: []string{"no-java-service.invalid"}, Backend: []string{"127.0.0.1:9"}}}
	}
	return gf, nil
}

// gateRoutes turns a service into gate routes. A single backend is one route;
// gate does its own load balancing when a route has several.
func gateRoutes(s model.Service) []GateRoute {
	hosts := append([]string(nil), s.Hostnames...)
	sort.Strings(hosts)

	var backends []string
	proxyProto := false
	for _, e := range s.Endpoints {
		backends = append(backends, net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port))))
		if e.ProxyProtocol {
			proxyProto = true
		}
	}
	return []GateRoute{{
		Host:          hosts,
		Backend:       backends,
		ProxyProtocol: proxyProto,
		CachePingTTL:  "10s",
	}}
}
