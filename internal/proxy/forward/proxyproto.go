// Package forward relays admitted connections to the backend.
//
// Two jobs: tell the backend who the real client is, and then get out of the
// way as cheaply as possible.
package forward

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

// PROXY protocol v2 header layout (see the HAProxy specification).
var proxyV2Signature = []byte{
	0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
}

const (
	proxyV2VersionCommand = 0x21 // version 2, command PROXY
	proxyV2LocalCommand   = 0x20 // version 2, command LOCAL

	proxyV2TCPv4 = 0x11
	proxyV2TCPv6 = 0x21
)

// AppendProxyV2 prepends a PROXY protocol v2 header describing the connection
// from src to dst.
//
// Without this the backend sees every player as coming from the edge, which
// breaks bans, per-player rate limits and any geo logic — and makes the edge
// itself look like the attacker during an incident.
//
// The header goes on the wire in clear text. Over a tunnel that is irrelevant;
// with transport: direct it means the real client address travels unprotected,
// which is noted in ADR 0003.
func AppendProxyV2(dst []byte, client, proxy netip.AddrPort) ([]byte, error) {
	if !client.IsValid() || !proxy.IsValid() {
		return nil, fmt.Errorf("forward: invalid address pair %s -> %s", client, proxy)
	}

	// Both endpoints must be the same family. Mixing them is not
	// representable in the protocol, and silently sending a LOCAL header
	// would make the backend fall back to the edge address without saying so.
	ca, pa := client.Addr().Unmap(), proxy.Addr().Unmap()
	if ca.Is4() != pa.Is4() {
		return nil, fmt.Errorf("forward: address family mismatch, client %s and proxy %s", ca, pa)
	}

	dst = append(dst, proxyV2Signature...)
	dst = append(dst, proxyV2VersionCommand)

	if ca.Is4() {
		dst = append(dst, proxyV2TCPv4)
		dst = binary.BigEndian.AppendUint16(dst, 12) // 4+4 addresses, 2+2 ports
		c4, p4 := ca.As4(), pa.As4()
		dst = append(dst, c4[:]...)
		dst = append(dst, p4[:]...)
	} else {
		dst = append(dst, proxyV2TCPv6)
		dst = binary.BigEndian.AppendUint16(dst, 36) // 16+16 addresses, 2+2 ports
		c16, p16 := ca.As16(), pa.As16()
		dst = append(dst, c16[:]...)
		dst = append(dst, p16[:]...)
	}

	dst = binary.BigEndian.AppendUint16(dst, client.Port())
	dst = binary.BigEndian.AppendUint16(dst, proxy.Port())
	return dst, nil
}

// AppendProxyV2Local writes a LOCAL header, telling the backend the connection
// originates from the proxy itself. Used for health checks, which must not be
// attributed to a player.
func AppendProxyV2Local(dst []byte) []byte {
	dst = append(dst, proxyV2Signature...)
	dst = append(dst, proxyV2LocalCommand)
	dst = append(dst, 0x00) // unspecified family and protocol
	return binary.BigEndian.AppendUint16(dst, 0)
}

// AddrPort converts a net.Addr to a netip.AddrPort.
func AddrPort(a net.Addr) (netip.AddrPort, error) {
	switch v := a.(type) {
	case *net.TCPAddr:
		ap := v.AddrPort()
		if !ap.IsValid() {
			return netip.AddrPort{}, fmt.Errorf("forward: invalid TCP address %s", a)
		}
		return ap, nil
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("forward: cannot interpret address %s: %w", a, err)
		}
		return ap, nil
	}
}
