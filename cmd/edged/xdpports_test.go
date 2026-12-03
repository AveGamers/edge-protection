package main

import (
	"errors"
	"testing"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

type fakePorts struct {
	m       map[portKey]uint32
	failSet uint16
}

func (f *fakePorts) Ports() ([]xdp.PortPolicy, error) {
	var out []xdp.PortPolicy
	for k, v := range f.m {
		out = append(out, xdp.PortPolicy{Port: k.port, Proto: k.proto, Flags: v})
	}
	return out, nil
}

func (f *fakePorts) SetPort(port uint16, proto uint8, flags uint32) error {
	if port == f.failSet {
		return errors.New("map full")
	}
	f.m[portKey{port, proto}] = flags
	return nil
}

func (f *fakePorts) DeletePort(port uint16, proto uint8) error {
	delete(f.m, portKey{port, proto})
	return nil
}

func TestDesiredPorts(t *testing.T) {
	n := registry.Node{
		Management: firewall.Management{SSHPorts: []uint16{22}},
		WebPorts:   []uint16{443},
		Tunnels:    []registry.Tunnel{{Interface: "wg0", ListenPort: 51820}},
		Services: []model.Service{
			{Enabled: true, Protocol: model.ProtocolMinecraftJava, Listen: []model.ListenAddr{{Port: 25565}}},
			{Enabled: true, Protocol: model.ProtocolMinecraftBedrock, Listen: []model.ListenAddr{{Port: 19132}}},
			{Enabled: true, Protocol: model.ProtocolUDP, Listen: []model.ListenAddr{{Port: 24454}}},
			{Enabled: true, Protocol: model.ProtocolHTTP, Listen: []model.ListenAddr{{Port: 443}}},
			{Enabled: false, Protocol: model.ProtocolTCP, Listen: []model.ListenAddr{{Port: 2000}}},
		}}
	want := map[portKey]uint32{
		{25565, xdp.ProtoTCP}: xdp.PortFlagSynRate,
		{19132, xdp.ProtoUDP}: xdp.PortFlagRakNet | xdp.PortFlagUDPRate,
		{19132, xdp.ProtoTCP}: 0,
		{24454, xdp.ProtoUDP}: xdp.PortFlagUDPRate,
		{22, xdp.ProtoTCP}:    0,
		{443, xdp.ProtoTCP}:   0,
		{51820, xdp.ProtoUDP}: 0,
	}
	got := desiredPorts(n)
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%v: got %b, want %b", k, got[k], v)
		}
	}
}

func TestSyncPortsReplacesStale(t *testing.T) {
	f := &fakePorts{m: map[portKey]uint32{{25565, xdp.ProtoTCP}: xdp.PortFlagSynRate, {1, xdp.ProtoUDP}: 0}}
	want := map[portKey]uint32{{25565, xdp.ProtoTCP}: xdp.PortFlagSynRate, {19132, xdp.ProtoUDP}: xdp.PortFlagRakNet}
	if err := syncPorts(f, want, true, true); err != nil {
		t.Fatal(err)
	}
	if len(f.m) != 2 || f.m[portKey{19132, xdp.ProtoUDP}] != xdp.PortFlagRakNet {
		t.Errorf("ports = %v", f.m)
	}
}

func TestSyncPortsWithoutPruneKeepsUnknown(t *testing.T) {
	f := &fakePorts{m: map[portKey]uint32{{19132, xdp.ProtoUDP}: xdp.PortFlagRakNet}}
	if err := syncPorts(f, map[portKey]uint32{{25565, xdp.ProtoTCP}: 0}, false, true); err != nil {
		t.Fatal(err)
	}
	if len(f.m) != 2 {
		t.Errorf("existing policy dropped without prune: %v", f.m)
	}
}

func TestSyncPortsRestoresOnFailure(t *testing.T) {
	before := map[portKey]uint32{{25565, xdp.ProtoTCP}: xdp.PortFlagSynRate, {1, xdp.ProtoUDP}: 0}
	f := &fakePorts{m: map[portKey]uint32{}, failSet: 3}
	for k, v := range before {
		f.m[k] = v
	}
	want := map[portKey]uint32{{2, xdp.ProtoUDP}: 0, {3, xdp.ProtoUDP}: 0, {25565, xdp.ProtoTCP}: 0}
	if err := syncPorts(f, want, true, true); err == nil {
		t.Fatal("expected an error")
	}
	if len(f.m) != len(before) {
		t.Fatalf("ports not restored: %v", f.m)
	}
	for k, v := range before {
		if f.m[k] != v {
			t.Errorf("%v not restored: %v", k, f.m)
		}
	}
}

func TestDesiredPortsMergesSafely(t *testing.T) {
	live := registry.Node{WebPorts: []uint16{}, Services: []model.Service{
		{Enabled: true, Protocol: model.ProtocolUDP, Listen: []model.ListenAddr{{Port: 24454}}},
		{Enabled: true, Protocol: model.ProtocolHTTP, Listen: []model.ListenAddr{{Port: 8443}}},
	}}
	pending := registry.Node{WebPorts: []uint16{}, Services: []model.Service{
		{Enabled: true, Protocol: model.ProtocolMinecraftBedrock, Listen: []model.ListenAddr{{Port: 24454}}},
	}}
	got := desiredPorts(live, pending)
	if f := got[portKey{24454, xdp.ProtoUDP}]; f != xdp.PortFlagUDPRate {
		t.Errorf("port reused by voice and Bedrock: flags %b, want UDP rate only", f)
	}
	if _, ok := got[portKey{8443, xdp.ProtoTCP}]; !ok {
		t.Error("HTTP listener missing")
	}
	if f := desiredPorts(pending)[portKey{24454, xdp.ProtoUDP}]; f&xdp.PortFlagRakNet == 0 {
		t.Error("Bedrock alone lost RakNet validation")
	}

	tunnel := registry.Node{WebPorts: []uint16{}, Tunnels: []registry.Tunnel{{Interface: "wg0", ListenPort: 51820}}}
	reuse := registry.Node{WebPorts: []uint16{}, Services: []model.Service{
		{Enabled: true, Protocol: model.ProtocolUDP, Listen: []model.ListenAddr{{Port: 51820}}},
	}}
	if f := desiredPorts(tunnel, reuse)[portKey{51820, xdp.ProtoUDP}]; f != 0 {
		t.Errorf("tunnel port got a limiter: %b", f)
	}
}

func TestAdditiveSyncNeverAddsRakNetToExistingPort(t *testing.T) {
	f := &fakePorts{m: map[portKey]uint32{{24454, xdp.ProtoUDP}: xdp.PortFlagUDPRate}}
	want := map[portKey]uint32{
		{24454, xdp.ProtoUDP}: xdp.PortFlagRakNet | xdp.PortFlagUDPRate,
		{19132, xdp.ProtoUDP}: xdp.PortFlagRakNet | xdp.PortFlagUDPRate,
	}
	if err := syncPorts(f, want, false, true); err != nil {
		t.Fatal(err)
	}
	if f.m[portKey{24454, xdp.ProtoUDP}]&xdp.PortFlagRakNet != 0 {
		t.Error("additive sync added RakNet to a port that may carry other traffic")
	}
	if f.m[portKey{19132, xdp.ProtoUDP}]&xdp.PortFlagRakNet == 0 {
		t.Error("new Bedrock port lacks RakNet")
	}
	if err := syncPorts(f, want, true, true); err != nil {
		t.Fatal(err)
	}
	if f.m[portKey{24454, xdp.ProtoUDP}]&xdp.PortFlagRakNet == 0 {
		t.Error("strict sync did not tighten the settled port")
	}
}

func TestAdditiveSyncNeverTightens(t *testing.T) {
	f := &fakePorts{m: map[portKey]uint32{{8443, xdp.ProtoTCP}: 0}}
	want := map[portKey]uint32{
		{8443, xdp.ProtoTCP}:  xdp.PortFlagSynRate,
		{19132, xdp.ProtoUDP}: xdp.PortFlagRakNet | xdp.PortFlagUDPRate,
	}
	if err := syncPorts(f, want, false, false); err != nil {
		t.Fatal(err)
	}
	if f.m[portKey{8443, xdp.ProtoTCP}] != 0 {
		t.Error("additive sync added a SYN limit to a live port")
	}
	if f.m[portKey{19132, xdp.ProtoUDP}] != xdp.PortFlagUDPRate {
		t.Errorf("new port without a firewall baseline: flags %b, want UDP rate only", f.m[portKey{19132, xdp.ProtoUDP}])
	}
}
