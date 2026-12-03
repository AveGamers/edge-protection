package registry

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/model"
)

// exampleNode mirrors a realistic edge: a Java network behind the sentry+gate, a
// Bedrock service DNAT'd over the tunnel, and voice chat. This is the shape the
// registry has to keep consistent across three rendered artifacts.
func exampleNode() Node {
	return Node{
		Name:        "edge-01",
		WAN:         "eth0",
		PublicAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		Management: firewall.Management{
			SSHPorts:     []uint16{22},
			AdminSources: []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")},
		},
		Tunnels:   []Tunnel{{Interface: "wg0", ListenPort: 1551}},
		GateProxy: GateConfig{Listen: "127.0.0.1:25566"},
		Services: []model.Service{
			{
				Name:      "mc-main",
				Enabled:   true,
				Protocol:  model.ProtocolMinecraftJava,
				Listen:    []model.ListenAddr{{Port: 25565}},
				Hostnames: []string{"mc.example.com", "play.example.com", "*.play.example.com"},
				Endpoints: []model.Endpoint{{
					Name: "velocity", Host: "10.200.0.2", Port: 25565,
					Transport: model.TransportWireGuard, Tunnel: "wg0", ProxyProtocol: true,
				}},
			},
			{
				Name:     "bedrock-main",
				Enabled:  true,
				Protocol: model.ProtocolMinecraftBedrock,
				Listen:   []model.ListenAddr{{Port: 19132}},
				Endpoints: []model.Endpoint{{
					Name: "bedrock", Host: "10.200.0.2", Port: 19132,
					Transport: model.TransportWireGuard, Tunnel: "wg0",
				}},
			},
			{
				Name:     "voice-main",
				Enabled:  true,
				Protocol: model.ProtocolUDP,
				Listen:   []model.ListenAddr{{Port: 29999}},
				Endpoints: []model.Endpoint{{
					Name: "voice", Host: "10.200.0.2", Port: 29999,
					Transport: model.TransportWireGuard, Tunnel: "wg0",
				}},
			},
		},
	}
}

func TestNodeValidates(t *testing.T) {
	n := exampleNode()
	if err := n.Validate(); err != nil {
		t.Fatalf("the live-shaped node did not validate: %v", err)
	}
}

func TestFirewallReflectsServices(t *testing.T) {
	fw, err := exampleNode().Firewall()
	if err != nil {
		t.Fatal(err)
	}

	// The Java service is a local TCP listener (the sentry), not a forward.
	if !hasTCPPort(fw.LocalTCP, 25565) {
		t.Error("minecraft-java port 25565 not accepted on input")
	}
	// The WireGuard listen port is opened.
	if !hasUDPPort(fw.LocalUDP, 1551) {
		t.Error("wireguard port 1551 not accepted")
	}
	// Bedrock and voice are UDP forwards, not local listeners.
	if !hasForward(fw.Forwards, 19132) {
		t.Error("bedrock is not a UDP forward")
	}
	if !hasForward(fw.Forwards, 29999) {
		t.Error("voice is not a UDP forward")
	}
	// A UDP service must not also be a local TCP accept.
	if hasTCPPort(fw.LocalTCP, 19132) {
		t.Error("bedrock leaked into the TCP accept list")
	}
}

func TestSentryOnlyRoutesJava(t *testing.T) {
	fc, err := exampleNode().Sentry()
	if err != nil {
		t.Fatal(err)
	}
	// Exactly one route: the single Java service. Bedrock and voice never
	// touch the sentry.
	if len(fc.Routes) != 1 {
		t.Fatalf("expected 1 sentry route, got %d", len(fc.Routes))
	}
	r := fc.Routes[0]
	if r.Backend != "127.0.0.1:25566" {
		t.Errorf("sentry route should point at gate, got %q", r.Backend)
	}
	if !r.ProxyProtocol {
		t.Error("sentry must send PROXY protocol to gate")
	}
}

func TestSentryRoutesSplitByOfflineMessage(t *testing.T) {
	n := exampleNode()
	java := n.Services[0]
	java.OfflineMessage = "§cMaintenance"
	other := java
	other.Name = "lobby"
	other.Hostnames = []string{"lobby.example.com"}
	other.OfflineMessage = ""
	n.Services = append(n.Services, other)
	n.Services[0] = java
	fc, err := n.Sentry()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Routes) != 2 {
		t.Fatalf("expected 2 sentry routes, got %+v", fc.Routes)
	}
	plain, msg := fc.Routes[0], fc.Routes[1]
	if plain.OfflineMessage != "" || !contains(plain.Hosts, "192.0.2.10") || !contains(plain.Hosts, "lobby.example.com") {
		t.Errorf("route without message: %+v", plain)
	}
	if msg.OfflineMessage != "§cMaintenance" || contains(msg.Hosts, "192.0.2.10") {
		t.Errorf("route with message: %+v", msg)
	}
}

func TestSentryRouteIncludesRawIP(t *testing.T) {
	// A raw-IP connection carries the IP as its handshake hostname. If the
	// node's public address is not a route, such a connection is a rejected
	// unknown host — which would break anyone connecting by IP.
	fc, err := exampleNode().Sentry()
	if err != nil {
		t.Fatal(err)
	}
	if !contains(fc.Routes[0].Hosts, "192.0.2.10") {
		t.Errorf("sentry route is missing the node's public IP; hosts: %v", fc.Routes[0].Hosts)
	}
	if !contains(fc.Routes[0].Hosts, "mc.example.com") {
		t.Error("sentry route is missing the configured hostname")
	}
}

func TestSentryNeverBlocksAdminSources(t *testing.T) {
	// The programmatic form of the cutover self-lockout lesson: management
	// sources are exempt from blocking, generated automatically so nobody has
	// to remember to add them.
	fc, err := exampleNode().Sentry()
	if err != nil {
		t.Fatal(err)
	}
	if !contains(fc.Blocking.NeverBlock, "198.51.100.7/32") {
		t.Errorf("admin source not carried into neverBlock: %v", fc.Blocking.NeverBlock)
	}
}

func TestGateRoutesRealBackends(t *testing.T) {
	gf, err := exampleNode().Gate()
	if err != nil {
		t.Fatal(err)
	}
	if gf.Config.Bind != "127.0.0.1:25566" {
		t.Errorf("gate should bind loopback, got %q", gf.Config.Bind)
	}
	if !gf.Config.ProxyProtocol {
		t.Error("gate must accept inbound PROXY protocol from the sentry")
	}
	if len(gf.Config.Lite.Routes) != 1 {
		t.Fatalf("expected 1 gate route, got %d", len(gf.Config.Lite.Routes))
	}
	route := gf.Config.Lite.Routes[0]
	if !contains(route.Backend, "10.200.0.2:25565") {
		t.Errorf("gate route does not target the real backend: %v", route.Backend)
	}
	if !route.ProxyProtocol {
		t.Error("gate must forward PROXY protocol to the origin")
	}
}

// This is the test that justifies the whole package: one definition, three
// artifacts, and the Java port is consistent across all of them.
func TestConsistencyAcrossArtifacts(t *testing.T) {
	n := exampleNode()
	fw, err := n.Firewall()
	if err != nil {
		t.Fatal(err)
	}
	fc, err := n.Sentry()
	if err != nil {
		t.Fatal(err)
	}
	gf, err := n.Gate()
	if err != nil {
		t.Fatal(err)
	}

	// The Java hostname must appear in both the sentry route (admission) and
	// the gate route (routing). A drift between them is exactly the class of
	// bug this package exists to prevent.
	if !contains(fc.Routes[0].Hosts, "mc.example.com") ||
		!contains(gf.Config.Lite.Routes[0].Host, "mc.example.com") {
		t.Error("the Java hostname is not consistent between sentry and gate")
	}

	// The sentry listens on the Java TCP port; the firewall must accept it.
	if !hasTCPPort(fw.LocalTCP, 25565) {
		t.Error("the firewall does not accept the port the sentry listens on")
	}

	// gate's loopback bind must match where the sentry sends traffic.
	if gf.Config.Bind != fc.Routes[0].Backend {
		t.Errorf("sentry sends to %q but gate binds %q", fc.Routes[0].Backend, gf.Config.Bind)
	}
}

func TestGateMarshalsToYAML(t *testing.T) {
	gf, err := exampleNode().Gate()
	if err != nil {
		t.Fatal(err)
	}
	out, err := gf.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// The field tags are a contract with an external program; check the keys
	// gate actually reads are present and spelled as gate expects.
	for _, key := range []string{"config:", "bind:", "lite:", "routes:", "proxyProtocol:"} {
		if !strings.Contains(string(out), key) {
			t.Errorf("gate YAML is missing key %q:\n%s", key, out)
		}
	}
}

func TestValidateRejectsDuplicatePort(t *testing.T) {
	n := exampleNode()
	// Two services on the same UDP port.
	n.Services = append(n.Services, model.Service{
		Name:     "clash",
		Enabled:  true,
		Protocol: model.ProtocolUDP,
		Listen:   []model.ListenAddr{{Port: 19132}}, // same as bedrock
		Endpoints: []model.Endpoint{{
			Name: "x", Host: "10.200.0.9", Port: 1,
			Transport: model.TransportDirect,
		}},
	})
	if err := n.Validate(); err == nil {
		t.Fatal("two services on the same UDP port must not validate")
	}
}

func TestBedrockAndTCPServicesAreForwarded(t *testing.T) {
	n := exampleNode()
	n.Services = append(n.Services, model.Service{
		Name: "tcp-app", Enabled: true, Protocol: model.ProtocolTCP,
		Listen: []model.ListenAddr{{Port: 7000}},
		Endpoints: []model.Endpoint{{
			Name: "app", Host: "10.200.0.3", Port: 7000,
			Transport: model.TransportWireGuard, Tunnel: "wg0",
		}},
	})
	fw, err := n.Firewall()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fw.Forwards {
		got[fmt.Sprintf("%s/%d", map[bool]string{true: "tcp", false: "udp"}[f.TCP], f.Port)] = true
	}
	// Bedrock forwards TCP for NetherNet signaling; a plain TCP service is a
	// forward, not a local accept nothing listens on.
	for _, want := range []string{"udp/19132", "tcp/19132", "udp/29999", "tcp/7000"} {
		if !got[want] {
			t.Errorf("missing forward %s, have %v", want, got)
		}
	}
	if hasTCPPort(fw.LocalTCP, 7000) {
		t.Error("tcp service accepted on input with nothing listening")
	}
}

func TestValidateRejectsTCPClashWithBedrock(t *testing.T) {
	n := exampleNode()
	n.Services = append(n.Services, model.Service{
		Name: "clash", Enabled: true, Protocol: model.ProtocolTCP,
		Listen:    []model.ListenAddr{{Port: 19132}},
		Endpoints: []model.Endpoint{{Name: "x", Host: "10.200.0.9", Port: 1, Transport: model.TransportDirect}},
	})
	if err := n.Validate(); err == nil {
		t.Fatal("a TCP service on Bedrock's port must not validate")
	}
	n = exampleNode()
	n.Services = append(n.Services, model.Service{
		Name: "clash", Enabled: true, Protocol: model.ProtocolTCP,
		Listen:    []model.ListenAddr{{Port: 25565}},
		Endpoints: []model.Endpoint{{Name: "x", Host: "10.200.0.9", Port: 1, Transport: model.TransportDirect}},
	})
	if err := n.Validate(); err == nil {
		t.Fatal("a TCP forward on the Java port must not validate")
	}
}

func TestBedrockSharingJavaPortSkipsTCPForward(t *testing.T) {
	// Geyser with external signaling may share the Java port; the edge keeps
	// TCP for the sentry and forwards only UDP.
	n := exampleNode()
	n.Services[1].Listen = []model.ListenAddr{{Port: 25565}}
	fw, err := n.Firewall()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fw.Forwards {
		if f.TCP && f.Port == 25565 {
			t.Fatal("Bedrock's TCP forward diverts the Java port")
		}
	}
	if !hasTCPPort(fw.LocalTCP, 25565) {
		t.Error("Java port no longer accepted")
	}
}

func TestValidateRejectsForwardOnEdgePorts(t *testing.T) {
	for name, listen := range map[string][]model.ListenAddr{
		"web port":  {{Port: 443}},
		"ssh port":  {{Port: 22}},
		"two ports": {{Port: 7000}, {Port: 7001}},
	} {
		n := exampleNode()
		n.Services = append(n.Services, model.Service{
			Name: "x", Enabled: true, Protocol: model.ProtocolTCP, Listen: listen,
			Endpoints: []model.Endpoint{{Name: "x", Host: "10.200.0.9", Port: 1, Transport: model.TransportDirect}},
		})
		if err := n.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

func TestValidateRejectsDNSBackendForUDP(t *testing.T) {
	// nftables can only DNAT to an address, so a DNS name on a UDP backend is
	// a config error that would otherwise fail cryptically at apply time.
	n := exampleNode()
	n.Services[1].Endpoints[0].Host = "backend.internal"
	if err := n.Validate(); err == nil {
		t.Fatal("a DNS name on a UDP backend must not validate")
	}
}

func TestDisabledServiceProducesNothing(t *testing.T) {
	n := exampleNode()
	n.Services[0].Enabled = false // disable the Java service

	fc, err := n.Sentry()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Routes) != 0 {
		t.Error("a disabled service still produced a sentry route")
	}
	fw, err := n.Firewall()
	if err != nil {
		t.Fatal(err)
	}
	if hasTCPPort(fw.LocalTCP, 25565) {
		t.Error("a disabled service still opened its firewall port")
	}
}

// --- helpers ---------------------------------------------------------------

func hasTCPPort(ports []firewall.Port, p uint16) bool {
	for _, x := range ports {
		if x.Number == p {
			return true
		}
	}
	return false
}
func hasUDPPort(ports []firewall.Port, p uint16) bool { return hasTCPPort(ports, p) }

func hasForward(fwds []firewall.Forward, port uint16) bool {
	for _, f := range fwds {
		if f.Port == port {
			return true
		}
	}
	return false
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func TestMultipleJavaServicesShareThePort(t *testing.T) {
	// Jonas asked whether several Java services can coexist. They can: they all
	// listen on 25565 and are told apart by hostname at gate. Only a hostname
	// collision is an error.
	n := exampleNode()
	n.Services = append(n.Services, model.Service{
		Name:      "mc-event",
		Enabled:   true,
		Protocol:  model.ProtocolMinecraftJava,
		Listen:    []model.ListenAddr{{Port: 25565}}, // same port as mc-main
		Hostnames: []string{"event.example.com"},     // different hostname
		Endpoints: []model.Endpoint{{
			Name: "event", Host: "10.200.0.2", Port: 25566,
			Transport: model.TransportWireGuard, Tunnel: "wg0", ProxyProtocol: true,
		}},
	})
	if err := n.Validate(); err != nil {
		t.Fatalf("two Java services on 25565 with distinct hostnames should validate: %v", err)
	}

	// The sentry gets ONE aggregated route with both services' hostnames.
	fc, err := n.Sentry()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Routes) != 1 {
		t.Fatalf("expected 1 aggregated sentry route, got %d", len(fc.Routes))
	}
	if !contains(fc.Routes[0].Hosts, "mc.example.com") || !contains(fc.Routes[0].Hosts, "event.example.com") {
		t.Errorf("aggregated route missing a hostname: %v", fc.Routes[0].Hosts)
	}
	// gate gets a route per service.
	gf, err := n.Gate()
	if err != nil {
		t.Fatal(err)
	}
	if len(gf.Config.Lite.Routes) != 2 {
		t.Errorf("expected 2 gate routes (one per Java service), got %d", len(gf.Config.Lite.Routes))
	}
	// The firewall accepts 25565 exactly once, not twice.
	fw, _ := n.Firewall()
	count := 0
	for _, p := range fw.LocalTCP {
		if p.Number == 25565 {
			count++
		}
	}
	if count != 1 {
		t.Errorf("port 25565 accepted %d times, want exactly 1", count)
	}
}

func TestHostnameCollisionAcrossJavaServicesRejected(t *testing.T) {
	n := exampleNode()
	n.Services = append(n.Services, model.Service{
		Name:      "mc-clash",
		Enabled:   true,
		Protocol:  model.ProtocolMinecraftJava,
		Listen:    []model.ListenAddr{{Port: 25565}},
		Hostnames: []string{"mc.example.com"}, // already used by mc-main
		Endpoints: []model.Endpoint{{
			Name: "x", Host: "10.200.0.9", Port: 1,
			Transport: model.TransportWireGuard, Tunnel: "wg0",
		}},
	})
	if err := n.Validate(); err == nil {
		t.Fatal("two Java services claiming the same hostname must not validate")
	}
}

func TestRevisionsIncludeHistory(t *testing.T) {
	st, err := LoadNodeStore(filepath.Join(t.TempDir(), "node.json"), exampleNode())
	if err != nil {
		t.Fatal(err)
	}
	first := st.Node()
	next := first
	next.Management.AdminSources = nil
	if err := st.SetNode(next); err != nil {
		t.Fatal(err)
	}
	revs := st.Revisions()
	if len(revs) < 2 {
		t.Fatalf("want current plus history, got %d", len(revs))
	}
}

// Without a Java service gate still needs a route to start; the sentry routes
// nothing to it, so the placeholder must never match a real hostname.
func TestGateIdleRouteWithoutJava(t *testing.T) {
	n := exampleNode()
	var keep []model.Service
	for _, s := range n.Services {
		if s.Protocol != model.ProtocolMinecraftJava {
			keep = append(keep, s)
		}
	}
	n.Services = keep
	gf, err := n.Gate()
	if err != nil {
		t.Fatal(err)
	}
	if r := gf.Config.Lite.Routes; len(r) != 1 || r[0].Host[0] != "no-java-service.invalid" {
		t.Fatalf("expected one idle route, got %+v", r)
	}
	fc, err := n.Sentry()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Routes) != 0 {
		t.Fatalf("sentry must route nothing without a Java service, got %+v", fc.Routes)
	}
}
