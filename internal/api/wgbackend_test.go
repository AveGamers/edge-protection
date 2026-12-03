package api

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/wg"
)

func TestBackendTunnelPairsBothEnds(t *testing.T) {
	edge, resp, err := backendTunnel(wgBackendRequest{Name: "wg0", Address: "10.66.0.1/24", Endpoint: "2001:db8::5"})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := wg.ListenPort(edge); err != nil || p != 51820 {
		t.Fatalf("edge config: port %d, %v", p, err)
	}
	field := func(text, key string) []string {
		return regexp.MustCompile(`(?m)^`+key+` = (.+)$`).FindAllStringSubmatch(text, -1)[0][1:]
	}
	edgePub, _ := wg.PublicKeyFor(field(edge, "PrivateKey")[0])
	backPub, _ := wg.PublicKeyFor(field(resp.BackendConfig, "PrivateKey")[0])
	if field(resp.BackendConfig, "PublicKey")[0] != edgePub || field(edge, "PublicKey")[0] != backPub || resp.PublicKey != edgePub {
		t.Fatal("the two ends do not carry each other's public keys")
	}
	if field(edge, "PresharedKey")[0] != field(resp.BackendConfig, "PresharedKey")[0] {
		t.Fatal("preshared keys differ")
	}
	for _, want := range []string{"Address = 10.66.0.2/24", "Endpoint = [2001:db8::5]:51820", "PostUp = ip rule add from 10.66.0.2 table 51820"} {
		if !strings.Contains(resp.BackendConfig, want) {
			t.Fatalf("backend config lacks %q:\n%s", want, resp.BackendConfig)
		}
	}
	if !strings.Contains(edge, "AllowedIPs = 10.66.0.2/32") || resp.BackendAddress != "10.66.0.2" {
		t.Fatalf("edge peer: %s", edge)
	}
}

func TestBackendTunnelRejectsBadInput(t *testing.T) {
	for _, r := range []wgBackendRequest{
		{Address: "10.66.0.1", Endpoint: "edge.example.net"},        // no network
		{Address: "10.66.0.0/24", Endpoint: "edge.example.net"},     // network address
		{Address: "10.66.0.254/24", Endpoint: "edge.example.net"},   // backend would be broadcast
		{Address: "10.66.0.1/31", Endpoint: "edge.example.net"},     // no room
		{Address: "fd00::1/64", Endpoint: "edge.example.net"},       // IPv6
		{Address: "10.66.0.1/24", Endpoint: "x\nPostUp = rm -rf /"}, // injection
		{Address: "10.66.0.1/24", Endpoint: ""},
	} {
		if _, _, err := backendTunnel(r); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
}

type fakeWGConfigs struct {
	WGService
	configs map[string]string
}

func (f fakeWGConfigs) ListConfigs() ([]string, error) {
	var out []string
	for n := range f.configs {
		out = append(out, n)
	}
	return out, nil
}

func (f fakeWGConfigs) ReadConfig(name string) (string, error) { return f.configs[name], nil }

func TestTunnelNetworkMustBeFree(t *testing.T) {
	s, _ := testServer(t)
	s.wg = fakeWGConfigs{configs: map[string]string{"wg1": "[Interface]\nPrivateKey = " + wgtypesKey(t) + "\nAddress = 10.66.0.1/24 # edge\n\n[Peer]\nEndpoint = backend.invalid:51820\n"}}
	if err := s.tunnelNetworkFree(netip.MustParsePrefix("10.66.0.0/24")); err == nil {
		t.Fatal("overlap with another tunnel accepted")
	}
	if err := s.tunnelNetworkFree(netip.MustParsePrefix("127.0.0.0/30")); err == nil {
		t.Fatal("overlap with a local address accepted")
	}
	if err := s.tunnelNetworkFree(netip.MustParsePrefix("10.66.1.0/24")); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelPortMustBeFree(t *testing.T) {
	s, _ := testServer(t)
	s.registry = &fakeRegistry{node: registry.Node{WAN: "eth0", Management: firewall.Management{SSHPorts: []uint16{22}},
		Tunnels: []registry.Tunnel{{Interface: "backup", ListenPort: 51820}}}}
	conf := "[Interface]\nPrivateKey = " + wgtypesKey(t) + "\nListenPort = 51820\n"
	if err := s.tunnelPrecheck("wg0", conf); err == nil {
		t.Fatal("second tunnel on one port accepted")
	}
	if err := s.tunnelPrecheck("backup", conf); err != nil {
		t.Fatalf("editing the tunnel that owns the port: %v", err)
	}
}

func wgtypesKey(t *testing.T) string {
	k, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return k.Private
}

func TestBackendTunnelUDPPortRules(t *testing.T) {
	_, resp, err := backendTunnel(wgBackendRequest{Address: "10.66.0.1/24", Endpoint: "203.0.113.10", UDPPorts: []uint16{19132, 19132, 19133}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"PostUp = ip rule add ipproto udp sport 19132 table 51820",
		"PreDown = ip rule del ipproto udp sport 19132 table 51820",
		"PostUp = ip rule add ipproto udp sport 19133 table 51820",
	} {
		if !strings.Contains(resp.BackendConfig, want) {
			t.Errorf("missing %q in\n%s", want, resp.BackendConfig)
		}
	}
	if strings.Count(resp.BackendConfig, "sport 19132 table 51820") != 2 {
		t.Error("duplicate port must yield one rule pair")
	}
	_, plain, _ := backendTunnel(wgBackendRequest{Address: "10.66.0.1/24", Endpoint: "203.0.113.10"})
	if strings.Contains(plain.BackendConfig, "sport") {
		t.Error("no UDP ports, no rules")
	}
	if _, _, err := backendTunnel(wgBackendRequest{Address: "10.66.0.1/24", Endpoint: "203.0.113.10", UDPPorts: []uint16{0}}); err == nil {
		t.Error("port 0 accepted")
	}
}

func TestBackendTunnelDualStack(t *testing.T) {
	edge, resp, err := backendTunnel(wgBackendRequest{Address: "10.66.0.1/24", Address6: "fd66::1/64", Endpoint: "203.0.113.10", UDPPorts: []uint16{19132}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.66.0.1/24, fd66::1/64", "AllowedIPs = 10.66.0.2/32, fd66::2/128"} {
		if !strings.Contains(edge, want) {
			t.Errorf("edge config lacks %q:\n%s", want, edge)
		}
	}
	for _, want := range []string{
		"Address = 10.66.0.2/24, fd66::2/64",
		"PostUp = ip -6 rule add from fd66::2 table 51820",
		"PostUp = ip -6 rule add ipproto udp sport 19132 table 51820",
		"AllowedIPs = 0.0.0.0/0, ::/0",
	} {
		if !strings.Contains(resp.BackendConfig, want) {
			t.Errorf("backend config lacks %q:\n%s", want, resp.BackendConfig)
		}
	}
	if resp.BackendAddress6 != "fd66::2" {
		t.Errorf("backendAddress6 = %q", resp.BackendAddress6)
	}
	// The IPv4-only config must not change.
	_, v4, _ := backendTunnel(wgBackendRequest{Address: "10.66.0.1/24", Endpoint: "203.0.113.10"})
	if strings.Contains(v4.BackendConfig, "::") || !strings.Contains(v4.BackendConfig, "Address = 10.66.0.2/24\n") {
		t.Errorf("IPv4-only config changed:\n%s", v4.BackendConfig)
	}
	for _, bad := range []string{"10.0.0.1/24", "fd66::/64", "fd66::1/32", "fe80::1%eth0/64", "::ffff:10.0.0.1/120"} {
		if _, _, err := backendTunnel(wgBackendRequest{Address: "10.66.0.1/24", Address6: bad, Endpoint: "203.0.113.10"}); err == nil {
			t.Errorf("accepted address6 %q", bad)
		}
	}
}
