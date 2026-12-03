// Package wg reads and manages the node's WireGuard tunnels.
//
// One rule dominates everything here: private keys never leave the kernel. The
// netlink API can read them, but this package does not surface them — not in a
// struct, not in JSON, not in a log line. A tunnel private key in a web
// response or a log file is a full compromise of the link, and the easiest way
// to guarantee it never happens is to never carry the value out of this file.
//
// Reads are safe on a live node. Writes are not: on this edge wg0 carries all
// backend traffic, and a bad peer change cuts every player off. The write
// methods exist for the control plane to use deliberately, behind the same
// confirm/rollback discipline as the firewall.
package wg

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// client is the slice of wgctrl.Client this package uses. Naming it as an
// interface lets the manager be tested with a fake, without a kernel or root.
type client interface {
	Devices() ([]*wgtypes.Device, error)
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
	Close() error
}

// Manager reads and configures WireGuard devices.
type Manager struct {
	c client

	// HandshakeStaleAfter is how long without a handshake marks a peer
	// unhealthy. WireGuard rekeys roughly every two minutes under traffic, so
	// three minutes of silence means the far side has genuinely gone away
	// rather than merely being idle between rekeys.
	HandshakeStaleAfter time.Duration
}

// DefaultHandshakeStale is the health threshold used when none is set.
const DefaultHandshakeStale = 3 * time.Minute

// New opens a WireGuard control client. It needs CAP_NET_ADMIN.
func New() (*Manager, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wg: opening control client: %w (need CAP_NET_ADMIN)", err)
	}
	return &Manager{c: c, HandshakeStaleAfter: DefaultHandshakeStale}, nil
}

// Close releases the control client.
func (m *Manager) Close() error {
	if m.c == nil {
		return nil
	}
	return m.c.Close()
}

func (m *Manager) staleAfter() time.Duration {
	if m.HandshakeStaleAfter <= 0 {
		return DefaultHandshakeStale
	}
	return m.HandshakeStaleAfter
}

// Device is the status of one WireGuard interface. It deliberately has no
// private-key field.
type Device struct {
	Name       string `json:"name"`
	PublicKey  string `json:"publicKey"`
	ListenPort int    `json:"listenPort"`
	Peers      []Peer `json:"peers"`
}

// Peer is the status of one WireGuard peer.
type Peer struct {
	PublicKey  string         `json:"publicKey"`
	Endpoint   string         `json:"endpoint,omitempty"`
	AllowedIPs []netip.Prefix `json:"allowedIPs"`
	Keepalive  time.Duration  `json:"keepalive,omitempty"`

	// LastHandshake is zero if the peer has never completed one.
	LastHandshake time.Time `json:"lastHandshake,omitempty"`

	// RxBytes and TxBytes are cumulative since the interface came up.
	RxBytes int64 `json:"rxBytes"`
	TxBytes int64 `json:"txBytes"`

	// Healthy reflects a recent handshake — the single field the UI needs to
	// colour a peer green or red.
	Healthy bool `json:"healthy"`

	// Since is how long ago the last handshake was, for display. Zero when
	// there has never been one.
	Since time.Duration `json:"since,omitempty"`
}

// Devices returns the status of every WireGuard interface.
func (m *Manager) Devices() ([]Device, error) {
	devs, err := m.c.Devices()
	if err != nil {
		return nil, fmt.Errorf("wg: listing devices: %w", err)
	}
	out := make([]Device, 0, len(devs))
	for _, d := range devs {
		out = append(out, m.convert(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Device returns the status of one interface by name.
func (m *Manager) Device(name string) (Device, error) {
	d, err := m.c.Device(name)
	if err != nil {
		return Device{}, fmt.Errorf("wg: reading device %q: %w", name, err)
	}
	return m.convert(d), nil
}

// convert maps a wgtypes.Device to our public form, dropping the private key.
func (m *Manager) convert(d *wgtypes.Device) Device {
	now := time.Now()
	dev := Device{
		Name:       d.Name,
		PublicKey:  d.PublicKey.String(),
		ListenPort: d.ListenPort,
	}
	for _, p := range d.Peers {
		dev.Peers = append(dev.Peers, m.convertPeer(p, now))
	}
	// Stable order so a status read is diffable and the UI does not reshuffle.
	sort.Slice(dev.Peers, func(i, j int) bool {
		return dev.Peers[i].PublicKey < dev.Peers[j].PublicKey
	})
	return dev
}

func (m *Manager) convertPeer(p wgtypes.Peer, now time.Time) Peer {
	peer := Peer{
		PublicKey: p.PublicKey.String(),
		RxBytes:   p.ReceiveBytes,
		TxBytes:   p.TransmitBytes,
		Keepalive: p.PersistentKeepaliveInterval,
	}
	if p.Endpoint != nil {
		peer.Endpoint = p.Endpoint.String()
	}
	for _, ipnet := range p.AllowedIPs {
		if pref, ok := prefixFromIPNet(ipnet.IP, ipnet.Mask); ok {
			peer.AllowedIPs = append(peer.AllowedIPs, pref)
		}
	}
	if !p.LastHandshakeTime.IsZero() {
		peer.LastHandshake = p.LastHandshakeTime
		peer.Since = now.Sub(p.LastHandshakeTime)
		peer.Healthy = peer.Since < m.staleAfter()
	}
	return peer
}

// Healthy reports whether every peer of a device has a recent handshake. A
// device with no peers is trivially healthy.
func (d Device) Healthy() bool {
	for _, p := range d.Peers {
		if !p.Healthy {
			return false
		}
	}
	return true
}
