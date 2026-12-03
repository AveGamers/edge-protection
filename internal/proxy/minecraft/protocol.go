// Package minecraft parses just enough of the Minecraft Java protocol for the
// edge to decide whether to admit a connection.
//
// This is an adversarial parser. Everything it reads comes from an unverified
// client, much of it from clients actively trying to break it, so the rules
// are strict:
//
//   - every length is bounded before anything is allocated,
//   - a VarInt may never exceed five bytes,
//   - a short read is an error, never a partial result,
//   - no input can make the parser allocate more than a handshake's worth.
//
// It deliberately covers only the handshake and status phases. Once a
// connection is admitted, the edge stops interpreting and starts splicing —
// everything past login is between the client and the backend.
package minecraft

import (
	"errors"
	"fmt"
	"io"
)

// Protocol limits.
const (
	// MaxVarIntBytes is the encoding limit for a 32-bit VarInt. Anything
	// longer is a malformed stream, or a deliberate attempt to make the
	// parser read forever.
	MaxVarIntBytes = 5

	// MaxPacketSize bounds a handshake-phase packet. The real handshake is a
	// few dozen bytes; 32 KiB is already absurdly generous and exists only so
	// that unusual clients are not cut off.
	MaxPacketSize = 32 * 1024

	// MaxStringLen bounds any protocol string in bytes. The spec caps the
	// server address at 255 characters, but Forge appends markers and some
	// proxies add more, so this allows room without allowing abuse.
	MaxStringLen = 1024

	// MaxHandshakeAddress bounds the server address specifically. Anything
	// longer cannot be a hostname anybody could have configured.
	MaxHandshakeAddress = 512
)

// Errors returned by this package. They are distinguishable so the policy
// layer can tell "this client is confused" from "this client is attacking".
var (
	// ErrVarIntTooLong means a VarInt exceeded five bytes — malformed, and
	// the classic way to try to hang a naive parser.
	ErrVarIntTooLong = errors.New("minecraft: varint longer than 5 bytes")

	// ErrTooLarge means a declared length exceeded what the phase permits.
	ErrTooLarge = errors.New("minecraft: declared length exceeds limit")

	// ErrNegativeLength means a length field was negative. VarInts are
	// signed, so this is representable — and it is never legitimate.
	ErrNegativeLength = errors.New("minecraft: negative length")

	// ErrMalformed covers structurally invalid packets.
	ErrMalformed = errors.New("minecraft: malformed packet")

	// ErrLegacyPing means the client used the pre-1.7 ping (0xFE). Not an
	// attack — just a protocol the modern path cannot handle.
	ErrLegacyPing = errors.New("minecraft: legacy ping")
)

// Next-state values from the handshake packet.
const (
	StateStatus   = 1
	StateLogin    = 2
	StateTransfer = 3 // 1.20.5+
)

// LegacyPingMarker is the first byte of the pre-1.7 server list ping.
//
// It has to be recognised before anything else: read as a VarInt it decodes to
// a nonsensical length, and a parser that does not special-case it will report
// a malformed packet for what is merely an old client.
const LegacyPingMarker = 0xFE

// Reader reads protocol primitives from a byte slice.
//
// Slice-based rather than stream-based on purpose: the caller reads one bounded
// chunk from the socket and parses that. A parser that pulls from the socket
// itself would let a slow client hold a goroutine open for as long as it likes,
// which is precisely the slowloris the edge exists to stop.
type Reader struct {
	buf []byte
	pos int
}

// NewReader returns a Reader over buf. It does not copy.
func NewReader(buf []byte) *Reader { return &Reader{buf: buf} }

// Remaining reports how many bytes are left unread.
func (r *Reader) Remaining() int { return len(r.buf) - r.pos }

// Pos reports how many bytes have been consumed.
func (r *Reader) Pos() int { return r.pos }

// ReadByte reads a single byte.
func (r *Reader) ReadByte() (byte, error) {
	if r.pos >= len(r.buf) {
		return 0, io.ErrUnexpectedEOF
	}
	b := r.buf[r.pos]
	r.pos++
	return b, nil
}

// ReadVarInt reads a variable-length 32-bit integer.
//
// The five-byte cap is the important part: without it a stream of bytes with
// the continuation bit set makes the loop run until the buffer ends, and an
// attacker controls how long that takes.
func (r *Reader) ReadVarInt() (int32, error) {
	var (
		value uint32
		shift uint
	)
	for i := 0; i < MaxVarIntBytes; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		value |= uint32(b&0x7F) << shift
		if b&0x80 == 0 {
			return int32(value), nil
		}
		shift += 7
	}
	return 0, ErrVarIntTooLong
}

// ReadUnsignedShort reads a big-endian uint16.
func (r *Reader) ReadUnsignedShort() (uint16, error) {
	if r.Remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	v := uint16(r.buf[r.pos])<<8 | uint16(r.buf[r.pos+1])
	r.pos += 2
	return v, nil
}

// ReadString reads a length-prefixed UTF-8 string, rejecting anything longer
// than maxLen.
//
// The length is validated before the slice is taken, so a declared length of
// two billion costs a comparison rather than an allocation.
func (r *Reader) ReadString(maxLen int) (string, error) {
	n, err := r.ReadVarInt()
	if err != nil {
		return "", err
	}
	if n < 0 {
		return "", fmt.Errorf("%w: string length %d", ErrNegativeLength, n)
	}
	if int(n) > maxLen {
		return "", fmt.Errorf("%w: string of %d bytes exceeds %d", ErrTooLarge, n, maxLen)
	}
	if r.Remaining() < int(n) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

// VarIntLen returns the encoded size of v in bytes.
func VarIntLen(v int32) int {
	u := uint32(v)
	n := 1
	for u >= 0x80 {
		u >>= 7
		n++
	}
	return n
}

// AppendVarInt appends v to dst in VarInt encoding.
func AppendVarInt(dst []byte, v int32) []byte {
	u := uint32(v)
	for {
		if u < 0x80 {
			return append(dst, byte(u))
		}
		dst = append(dst, byte(u)|0x80)
		u >>= 7
	}
}

// AppendString appends a length-prefixed string.
func AppendString(dst []byte, s string) []byte {
	dst = AppendVarInt(dst, int32(len(s)))
	return append(dst, s...)
}

// AppendPacket frames a payload as [length][payload], where length covers the
// payload including its packet id.
func AppendPacket(dst, payload []byte) []byte {
	dst = AppendVarInt(dst, int32(len(payload)))
	return append(dst, payload...)
}
