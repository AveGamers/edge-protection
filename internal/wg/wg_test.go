package wg

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeClient stands in for wgctrl.Client so the logic can be tested without a
// kernel, root, or a real WireGuard interface.
type fakeClient struct {
	devices map[string]*wgtypes.Device
}

func (f *fakeClient) Devices() ([]*wgtypes.Device, error) {
	var out []*wgtypes.Device
	for _, d := range f.devices {
		out = append(out, d)
	}
	return out, nil
}

func (f *fakeClient) Device(name string) (*wgtypes.Device, error) {
	d, ok := f.devices[name]
	if !ok {
		return nil, net.UnknownNetworkError(name)
	}
	return d, nil
}

func (f *fakeClient) ConfigureDevice(string, wgtypes.Config) error { return nil }

func (f *fakeClient) Close() error { return nil }

// wg0Fixture mirrors the live wg0: one peer, the origin gateway, healthy.
func wg0Fixture(t *testing.T, lastHandshake time.Time) *fakeClient {
	t.Helper()
	priv, _ := wgtypes.GeneratePrivateKey()
	peerPriv, _ := wgtypes.GeneratePrivateKey()

	_, allowed1, _ := net.ParseCIDR("10.200.0.0/24")
	_, allowed2, _ := net.ParseCIDR("10.200.1.1/32")

	return &fakeClient{devices: map[string]*wgtypes.Device{
		"wg0": {
			Name:       "wg0",
			PublicKey:  priv.PublicKey(),
			PrivateKey: priv, // present, but must never surface
			ListenPort: 38375,
			Peers: []wgtypes.Peer{{
				PublicKey:                   peerPriv.PublicKey(),
				Endpoint:                    &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 1551},
				AllowedIPs:                  []net.IPNet{*allowed1, *allowed2},
				LastHandshakeTime:           lastHandshake,
				ReceiveBytes:                14535217380,
				TransmitBytes:               3171816392,
				PersistentKeepaliveInterval: 15 * time.Second,
			}},
		},
	}}
}

func TestDeviceStatusMapsCorrectly(t *testing.T) {
	fc := wg0Fixture(t, time.Now().Add(-30*time.Second))
	m := &Manager{c: fc}

	dev, err := m.Device("wg0")
	if err != nil {
		t.Fatal(err)
	}
	if dev.Name != "wg0" || dev.ListenPort != 38375 {
		t.Errorf("device fields wrong: %+v", dev)
	}
	if len(dev.Peers) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(dev.Peers))
	}
	p := dev.Peers[0]
	if p.Endpoint != "203.0.113.10:1551" {
		t.Errorf("endpoint = %q", p.Endpoint)
	}
	if p.RxBytes != 14535217380 || p.TxBytes != 3171816392 {
		t.Errorf("transfer counters wrong: rx=%d tx=%d", p.RxBytes, p.TxBytes)
	}
	if len(p.AllowedIPs) != 2 {
		t.Errorf("expected 2 allowed IPs, got %v", p.AllowedIPs)
	}
	if !p.Healthy {
		t.Error("a peer with a 30s-old handshake should be healthy")
	}
}

func TestHealthThreshold(t *testing.T) {
	// The rekey interval is ~2 min, so a peer must not flap unhealthy just for
	// being idle between rekeys — but a genuinely gone peer must show red.
	tests := []struct {
		age     time.Duration
		healthy bool
	}{
		{10 * time.Second, true},
		{2 * time.Minute, true},
		{4 * time.Minute, false},
		{time.Hour, false},
	}
	for _, tc := range tests {
		fc := wg0Fixture(t, time.Now().Add(-tc.age))
		m := &Manager{c: fc}
		dev, _ := m.Device("wg0")
		if got := dev.Peers[0].Healthy; got != tc.healthy {
			t.Errorf("handshake %s ago: healthy=%v, want %v", tc.age, got, tc.healthy)
		}
	}
}

func TestNeverHandshakedIsUnhealthy(t *testing.T) {
	fc := wg0Fixture(t, time.Time{}) // zero time: never handshaked
	m := &Manager{c: fc}
	dev, _ := m.Device("wg0")
	if dev.Peers[0].Healthy {
		t.Error("a peer that never handshaked must not be healthy")
	}
	if !dev.Peers[0].LastHandshake.IsZero() {
		t.Error("LastHandshake should stay zero for a peer that never handshaked")
	}
}

// The single most important test in this package: no code path may serialise a
// private key. A tunnel private key in an API response or a log is a full
// compromise of the link.
func TestPrivateKeyNeverSurfaces(t *testing.T) {
	fc := wg0Fixture(t, time.Now())
	privateKeyB64 := fc.devices["wg0"].PrivateKey.String()

	m := &Manager{c: fc}
	dev, err := m.Device("wg0")
	if err != nil {
		t.Fatal(err)
	}

	blob, err := json.Marshal(dev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), privateKeyB64) {
		t.Fatal("the device private key appeared in its JSON representation")
	}
	// Belt and suspenders: the public struct must have no field whose value is
	// the private key, whatever it is called.
	if strings.Contains(string(blob), "PrivateKey") || strings.Contains(string(blob), "privateKey") {
		t.Fatal("the serialised device has a private-key field")
	}
}

func TestDeviceHealthAggregates(t *testing.T) {
	healthy := wg0Fixture(t, time.Now().Add(-10*time.Second))
	m := &Manager{c: healthy}
	dev, _ := m.Device("wg0")
	if !dev.Healthy() {
		t.Error("a device with a healthy peer should be healthy")
	}

	stale := wg0Fixture(t, time.Now().Add(-time.Hour))
	m = &Manager{c: stale}
	dev, _ = m.Device("wg0")
	if dev.Healthy() {
		t.Error("a device with a stale peer should be unhealthy")
	}
}

func TestKeyPairGeneration(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	// The public key must actually derive from the private one — a mismatched
	// pair would produce a tunnel that silently never connects.
	derived, err := PublicKeyFor(kp.Private)
	if err != nil {
		t.Fatal(err)
	}
	if derived != kp.Public {
		t.Errorf("public key %q does not derive from the private key (%q)", kp.Public, derived)
	}

	// Two generations must differ.
	kp2, _ := GenerateKeyPair()
	if kp.Private == kp2.Private {
		t.Error("two generated key pairs are identical")
	}
}
