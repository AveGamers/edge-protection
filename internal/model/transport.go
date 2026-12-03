// Package model holds the declarative configuration model of an edge node.
//
// Everything the control plane renders — nftables rules, gate routes, Caddy
// sites, sentry policy — is derived from these types. They are the single
// source of truth; no component keeps its own parallel notion of what a
// service or a backend is.
package model

import "fmt"

// Transport describes how the edge reaches a backend.
//
// This is deliberately independent of how clients reach the edge. Filtering
// happens on the client side and never inspects the transport, so an endpoint
// can switch transports without touching a single filter rule.
type Transport string

const (
	// TransportWireGuard routes to the backend through a managed WireGuard
	// interface. Encrypted and authenticated; the backend needs no public
	// exposure. Default for new setups.
	TransportWireGuard Transport = "wireguard"

	// TransportDirect routes to the backend over the public uplink. The
	// backend must permit the edge's address on the relevant ports — that ACL
	// is then the only thing standing between the internet and the backend.
	//
	// Note that the PROXY protocol header travels in the clear on this path,
	// exposing the real client IP. The application payload is unaffected:
	// Minecraft, RakNet and Simple Voice Chat all negotiate their own
	// encryption end-to-end through the edge.
	TransportDirect Transport = "direct"
)

// Valid reports whether t is a known transport.
func (t Transport) Valid() bool {
	switch t {
	case TransportWireGuard, TransportDirect:
		return true
	default:
		return false
	}
}

// NeedsTunnel reports whether an endpoint using this transport must name a
// tunnel interface.
func (t Transport) NeedsTunnel() bool {
	return t == TransportWireGuard
}

func (t Transport) String() string { return string(t) }

// Protocol identifies the application protocol a service speaks. It selects
// which parser and policy engine the sentry applies.
type Protocol string

const (
	// ProtocolMinecraftJava is Minecraft Java Edition over TCP. Handshake is
	// host-routed, so services using it may declare Hostnames.
	ProtocolMinecraftJava Protocol = "minecraft-java"

	// ProtocolMinecraftBedrock is Minecraft Bedrock Edition over RakNet/UDP.
	ProtocolMinecraftBedrock Protocol = "minecraft-bedrock"

	// ProtocolHTTP is HTTP(S), terminated by Caddy.
	ProtocolHTTP Protocol = "http"

	// ProtocolTCP and ProtocolUDP forward without protocol awareness. They get
	// L3/L4 protection only — no L7 filtering is possible without a parser.
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// Valid reports whether p is a known protocol.
func (p Protocol) Valid() bool {
	switch p {
	case ProtocolMinecraftJava, ProtocolMinecraftBedrock,
		ProtocolHTTP, ProtocolTCP, ProtocolUDP:
		return true
	default:
		return false
	}
}

// HostRouted reports whether the protocol carries a hostname the edge can
// route on. Only host-routed protocols may declare Hostnames.
func (p Protocol) HostRouted() bool {
	switch p {
	case ProtocolMinecraftJava, ProtocolHTTP:
		return true
	default:
		return false
	}
}

// Network returns the L4 network the protocol runs on.
func (p Protocol) Network() string {
	switch p {
	case ProtocolMinecraftBedrock, ProtocolUDP:
		return "udp"
	default:
		return "tcp"
	}
}

// String implements fmt.Stringer.
func (p Protocol) String() string { return string(p) }

// errf is a small helper keeping validation messages consistent: they name the
// offending field and the value that was rejected, so an operator can find the
// problem in their config without reading our source.
func errf(field string, value any, reason string) error {
	return fmt.Errorf("%s: %q %s", field, fmt.Sprint(value), reason)
}
