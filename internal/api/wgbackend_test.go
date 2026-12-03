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
