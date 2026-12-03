package minecraft

import (
	"fmt"
	"strings"
)

// Handshake is the first packet a client sends. It carries everything the edge
// needs to route and to decide.
type Handshake struct {
	// ProtocolVersion identifies the client's protocol revision. Useful as a
	// signal: real clients send a version that actually exists, many bots
	// send 0 or a wildly implausible number.
	ProtocolVersion int32

	// ServerAddress is the hostname the client connected to, as the client
	// wrote it. This is the routing key — and, historically, the hole:
	// a catch-all route here forwards anything to the backend.
	ServerAddress string

	// ServerPort is the port the client believes it connected to. Purely
	// informational; clients routinely get it wrong via SRV records.
	ServerPort uint16

	// NextState is 1 for status, 2 for login, 3 for transfer.
	NextState int32

	// Raw is the complete handshake packet including its length prefix, so it
	// can be replayed verbatim to the backend once admitted.
	Raw []byte

	// ForgeMarker reports whether the address carried a FML/FML2 suffix,
	// which modded clients append after a NUL byte.
	ForgeMarker bool
}

// IsStatus reports whether the client is asking for a server list ping.
//
// This is the distinction the whole L7 defence rests on: status is cheap,
// anonymous and floodable, login is expensive and attributable. They need
// separate budgets.
func (h *Handshake) IsStatus() bool { return h.NextState == StateStatus }

// IsLogin reports whether the client intends to join.
func (h *Handshake) IsLogin() bool {
	return h.NextState == StateLogin || h.NextState == StateTransfer
}

// CleanAddress returns the server address with Forge markers and any trailing
// dot removed, lowercased — the form to match routes against.
//
// Without this, a client appending "\0FML\0" or a trailing dot bypasses an
// exact-match allowlist while still reaching the same backend.
func (h *Handshake) CleanAddress() string {
	addr := h.ServerAddress
	if i := strings.IndexByte(addr, 0); i >= 0 {
		addr = addr[:i]
	}
	addr = strings.TrimSuffix(addr, ".")
	return strings.ToLower(addr)
}

// ParseHandshake parses a handshake packet from buf.
//
// buf must contain at least one complete packet; extra bytes are ignored and
// reported through the returned length, so the caller can tell whether the
// client pipelined a following packet.
//
// Returns ErrLegacyPing for the pre-1.7 ping, which is not an error condition
// so much as a different protocol.
func ParseHandshake(buf []byte) (*Handshake, int, error) {
	if len(buf) == 0 {
		return nil, 0, ErrMalformed
	}

	// Must come before any VarInt read: 0xFE decodes as a VarInt to something
	// meaningless, and reporting "malformed" for a merely old client would be
	// wrong and would hide a real signal.
	if buf[0] == LegacyPingMarker {
		return nil, 0, ErrLegacyPing
	}

	r := NewReader(buf)

	length, err := r.ReadVarInt()
	if err != nil {
		return nil, 0, err
	}
	if length < 0 {
		return nil, 0, fmt.Errorf("%w: packet length %d", ErrNegativeLength, length)
	}
	if int(length) > MaxPacketSize {
		return nil, 0, fmt.Errorf("%w: packet of %d bytes exceeds %d",
			ErrTooLarge, length, MaxPacketSize)
	}
	if r.Remaining() < int(length) {
		// Not necessarily an attack — the handshake may simply be split
		// across segments. The caller decides whether to wait for more.
		return nil, 0, ErrShortRead{Need: r.Pos() + int(length), Have: len(buf)}
	}

	// Bound the body reader to the declared length so a packet cannot read
	// into whatever the client pipelined behind it.
	body := NewReader(buf[r.Pos() : r.Pos()+int(length)])

	packetID, err := body.ReadVarInt()
	if err != nil {
		return nil, 0, err
	}
	if packetID != 0x00 {
		return nil, 0, fmt.Errorf("%w: first packet has id 0x%02x, expected 0x00",
			ErrMalformed, packetID)
	}

	h := &Handshake{}
	if h.ProtocolVersion, err = body.ReadVarInt(); err != nil {
		return nil, 0, err
	}
	if h.ServerAddress, err = body.ReadString(MaxHandshakeAddress); err != nil {
		return nil, 0, err
	}
	if h.ServerPort, err = body.ReadUnsignedShort(); err != nil {
		return nil, 0, err
	}
	if h.NextState, err = body.ReadVarInt(); err != nil {
		return nil, 0, err
	}

	switch h.NextState {
	case StateStatus, StateLogin, StateTransfer:
	default:
		return nil, 0, fmt.Errorf("%w: next state %d is not 1, 2 or 3",
			ErrMalformed, h.NextState)
	}

	h.ForgeMarker = strings.IndexByte(h.ServerAddress, 0) >= 0

	total := r.Pos() + int(length)
	h.Raw = buf[:total]
	return h, total, nil
}

// ErrShortRead reports that more bytes are needed to complete a packet.
//
// A distinct type rather than a sentinel because the caller needs the number:
// it decides how much more to read, and a client that keeps asking for one
// more byte is a slowloris the caller can then recognise.
type ErrShortRead struct {
	Need int // total bytes required
	Have int // bytes available so far
}

func (e ErrShortRead) Error() string {
	return fmt.Sprintf("minecraft: incomplete packet, need %d bytes, have %d", e.Need, e.Have)
}

// PlausibleProtocol reports whether v could be a real client's protocol
// version.
//
// Not a security control on its own — a bot can send any number — but a strong
// signal when combined with others. Version 0 in particular is what a scanner
// sends when it does not care about the protocol at all, and it showed up in
// exactly that role in this edge's logs.
func PlausibleProtocol(v int32) bool {
	// 4 is 1.7.2, the first version speaking this protocol. The upper bound is
	// deliberately loose so a new release does not lock players out; it only
	// has to exclude obvious nonsense.
	return v >= 4 && v <= 2000
}
