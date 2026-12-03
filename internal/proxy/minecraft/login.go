package minecraft

import "fmt"

// MaxUsernameLen bounds a Minecraft username. The client enforces 3–16
// characters of [A-Za-z0-9_]; the edge is more lenient on the character set
// (it only needs the value to match a whitelist) but keeps the length cap so a
// forged Login Start cannot smuggle a large string past the parser.
const MaxUsernameLen = 16

// LoginStart is the first packet of the login phase (state 2, packet id 0x00).
// The edge reads only the username: it is the one attributable identity a
// joining client offers before encryption, and it is what a username whitelist
// is checked against.
type LoginStart struct {
	// Name is the player's declared username. Unverified at this point — the
	// backend authenticates it against Mojang — but sufficient to match an
	// operator-managed allow list, and that is all the edge uses it for.
	Name string

	// Raw is the complete Login Start packet including its length prefix, so it
	// can be replayed verbatim to the backend once admitted.
	Raw []byte
}

// ParseLoginStart parses a Login Start packet from buf.
//
// Like ParseHandshake it is strict and bounded: every length is checked before
// anything is read, a split packet surfaces as ErrShortRead so the caller can
// wait for more, and only the leading username is interpreted — the optional
// UUID and signature fields that later protocol versions append are left in Raw
// untouched, to be replayed to the backend.
func ParseLoginStart(buf []byte) (*LoginStart, int, error) {
	if len(buf) == 0 {
		return nil, 0, ErrShortRead{Need: 1, Have: 0}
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
		return nil, 0, ErrShortRead{Need: r.Pos() + int(length), Have: len(buf)}
	}

	body := NewReader(buf[r.Pos() : r.Pos()+int(length)])

	packetID, err := body.ReadVarInt()
	if err != nil {
		return nil, 0, err
	}
	if packetID != 0x00 {
		return nil, 0, fmt.Errorf("%w: login packet has id 0x%02x, expected 0x00",
			ErrMalformed, packetID)
	}

	ls := &LoginStart{}
	if ls.Name, err = body.ReadString(MaxUsernameLen); err != nil {
		return nil, 0, err
	}

	total := r.Pos() + int(length)
	ls.Raw = buf[:total]
	return ls, total, nil
}
