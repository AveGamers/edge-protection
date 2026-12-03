package minecraft

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// buildHandshake assembles a well-formed handshake packet.
func buildHandshake(protocol int32, addr string, port uint16, next int32) []byte {
	var body []byte
	body = AppendVarInt(body, 0x00) // packet id
	body = AppendVarInt(body, protocol)
	body = AppendString(body, addr)
	body = append(body, byte(port>>8), byte(port))
	body = AppendVarInt(body, next)
	return AppendPacket(nil, body)
}

func TestParseHandshakeRealClient(t *testing.T) {
	// Protocol 774 and mc.example.com are what the live edge actually sees.
	pkt := buildHandshake(774, "mc.example.com", 25565, StateStatus)

	h, n, err := ParseHandshake(pkt)
	if err != nil {
		t.Fatalf("valid handshake rejected: %v", err)
	}
	if n != len(pkt) {
		t.Errorf("consumed %d bytes, packet is %d", n, len(pkt))
	}
	if h.ProtocolVersion != 774 {
		t.Errorf("protocol = %d, want 774", h.ProtocolVersion)
	}
	if h.ServerAddress != "mc.example.com" {
		t.Errorf("address = %q", h.ServerAddress)
	}
	if h.ServerPort != 25565 {
		t.Errorf("port = %d", h.ServerPort)
	}
	if !h.IsStatus() || h.IsLogin() {
		t.Error("should be classified as status")
	}
	if !bytes.Equal(h.Raw, pkt) {
		t.Error("Raw must hold the packet verbatim for replay to the backend")
	}
}

func TestParseHandshakeLoginAndTransfer(t *testing.T) {
	for _, st := range []int32{StateLogin, StateTransfer} {
		h, _, err := ParseHandshake(buildHandshake(774, "mc.example.com", 25565, st))
		if err != nil {
			t.Fatalf("state %d rejected: %v", st, err)
		}
		if !h.IsLogin() || h.IsStatus() {
			t.Errorf("state %d should count as login", st)
		}
	}
}

func TestParseHandshakeRejectsInvalidNextState(t *testing.T) {
	for _, st := range []int32{0, 4, 99, -1} {
		if _, _, err := ParseHandshake(buildHandshake(774, "x.example", 25565, st)); err == nil {
			t.Errorf("next state %d was accepted", st)
		}
	}
}

func TestLegacyPingIsRecognised(t *testing.T) {
	// Read as a VarInt, 0xFE is meaningless. Reporting "malformed" for an old
	// client would hide a signal we actually want.
	for _, pkt := range [][]byte{
		{0xFE},                   // 1.4-1.5
		{0xFE, 0x01},             // 1.6
		{0xFE, 0x01, 0xFA, 0x00}, // 1.6 with plugin message
	} {
		_, _, err := ParseHandshake(pkt)
		if !errors.Is(err, ErrLegacyPing) {
			t.Errorf("ParseHandshake(%x) = %v, want ErrLegacyPing", pkt, err)
		}
	}
}

func TestVarIntBombIsBounded(t *testing.T) {
	// Continuation bit set forever. Without the five-byte cap the parser
	// reads until the buffer ends, and the attacker picks how long that is.
	bomb := bytes.Repeat([]byte{0xFF}, 1024)

	_, _, err := ParseHandshake(bomb)
	if !errors.Is(err, ErrVarIntTooLong) {
		t.Fatalf("varint bomb gave %v, want ErrVarIntTooLong", err)
	}
}

func TestVarIntExactlyFiveBytesIsAccepted(t *testing.T) {
	// Five bytes is the legitimate maximum; rejecting it would break clients.
	r := NewReader([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0x07})
	v, err := r.ReadVarInt()
	if err != nil {
		t.Fatalf("five-byte varint rejected: %v", err)
	}
	if v != 0x7FFFFFFF {
		t.Errorf("got %d, want %d", v, 0x7FFFFFFF)
	}
}

func TestHugeDeclaredLengthCostsNothing(t *testing.T) {
	// A declared length of ~2 GiB must be rejected on the comparison, never
	// by trying to hold the data.
	var pkt []byte
	pkt = AppendVarInt(pkt, 0x7FFFFFFF)
	pkt = append(pkt, 0x00)

	_, _, err := ParseHandshake(pkt)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestNegativeLengthsRejected(t *testing.T) {
	// VarInts are signed, so a negative length is representable — and is
	// never legitimate. A parser that uses it as a slice bound panics.
	var pkt []byte
	pkt = AppendVarInt(pkt, -1)
	pkt = append(pkt, 0x00)

	if _, _, err := ParseHandshake(pkt); err == nil {
		t.Fatal("negative packet length was accepted")
	}

	// Same for a string length inside an otherwise valid packet.
	var body []byte
	body = AppendVarInt(body, 0x00)
	body = AppendVarInt(body, 774)
	body = AppendVarInt(body, -5) // string length
	pkt = AppendPacket(nil, body)

	_, _, err := ParseHandshake(pkt)
	if !errors.Is(err, ErrNegativeLength) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("negative string length gave %v", err)
	}
}

func TestOverlongAddressRejected(t *testing.T) {
	long := strings.Repeat("a", MaxHandshakeAddress+1)
	_, _, err := ParseHandshake(buildHandshake(774, long, 25565, StateStatus))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestTruncatedHandshakeReportsWhatIsMissing(t *testing.T) {
	// A split handshake is normal TCP behaviour, not an attack. The caller
	// needs to know how much more to wait for — and a client that keeps
	// asking for one more byte is a slowloris the caller can then spot.
	full := buildHandshake(774, "mc.example.com", 25565, StateStatus)

	for cut := 1; cut < len(full); cut++ {
		_, _, err := ParseHandshake(full[:cut])
		if err == nil {
			t.Fatalf("truncation at %d was accepted", cut)
		}
		var short ErrShortRead
		if errors.As(err, &short) {
			if short.Need <= short.Have {
				t.Errorf("at cut %d: Need=%d must exceed Have=%d", cut, short.Need, short.Have)
			}
			if short.Need != len(full) {
				t.Errorf("at cut %d: Need=%d, want %d", cut, short.Need, len(full))
			}
		}
	}
}

func TestPipelinedPacketNotConsumed(t *testing.T) {
	// Clients routinely send handshake and status request together. The
	// handshake parse must stop at its own boundary.
	hs := buildHandshake(774, "mc.example.com", 25565, StateStatus)
	statusReq := AppendPacket(nil, []byte{0x00})
	combined := append(append([]byte{}, hs...), statusReq...)

	h, n, err := ParseHandshake(combined)
	if err != nil {
		t.Fatalf("rejected: %v", err)
	}
	if n != len(hs) {
		t.Errorf("consumed %d bytes, handshake is %d — it read into the next packet", n, len(hs))
	}
	if !bytes.Equal(h.Raw, hs) {
		t.Error("Raw must cover only the handshake")
	}
}

func TestBodyCannotReadPastItsDeclaredLength(t *testing.T) {
	// Declare a body shorter than the fields that follow. The parser must
	// fail rather than read into whatever the client pipelined behind it.
	var body []byte
	body = AppendVarInt(body, 0x00)
	body = AppendVarInt(body, 774)
	body = AppendString(body, "mc.example.com")
	// Port and next-state deliberately omitted.

	var pkt []byte
	pkt = AppendVarInt(pkt, int32(len(body)))
	pkt = append(pkt, body...)
	// Bytes that would satisfy the missing fields, if the parser overran.
	pkt = append(pkt, 0x63, 0xDD, 0x01)

	if _, _, err := ParseHandshake(pkt); err == nil {
		t.Fatal("parser read past the declared body length")
	}
}

func TestCleanAddress(t *testing.T) {
	// Every one of these reaches the same backend. An exact-match allowlist
	// that skips normalisation is bypassed by all but the first.
	tests := []struct{ in, want string }{
		{"mc.example.com", "mc.example.com"},
		{"MC.EXAMPLE.COM", "mc.example.com"},
		{"mc.example.com.", "mc.example.com"},
		{"mc.example.com\x00FML\x00", "mc.example.com"},
		{"mc.example.com\x00FML2\x00", "mc.example.com"},
		{"MC.Example.COM.\x00FML\x00", "mc.example.com"},
	}
	for _, tc := range tests {
		h := &Handshake{ServerAddress: tc.in}
		if got := h.CleanAddress(); got != tc.want {
			t.Errorf("CleanAddress(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestForgeMarkerDetected(t *testing.T) {
	h, _, err := ParseHandshake(buildHandshake(774, "mc.example.com\x00FML\x00", 25565, StateLogin))
	if err != nil {
		t.Fatal(err)
	}
	if !h.ForgeMarker {
		t.Error("Forge marker not detected")
	}
	if h.CleanAddress() != "mc.example.com" {
		t.Errorf("CleanAddress = %q", h.CleanAddress())
	}
}

func TestPlausibleProtocol(t *testing.T) {
	// 0 is what a scanner sends when it does not care about the protocol —
	// exactly what showed up in this edge's logs.
	for _, v := range []int32{0, -1, 3, 100000, 1 << 30} {
		if PlausibleProtocol(v) {
			t.Errorf("protocol %d should be implausible", v)
		}
	}
	for _, v := range []int32{4, 763, 774, 776} {
		if !PlausibleProtocol(v) {
			t.Errorf("protocol %d should be plausible", v)
		}
	}
}

func TestWrongPacketIDRejected(t *testing.T) {
	var body []byte
	body = AppendVarInt(body, 0x01) // not a handshake
	body = AppendVarInt(body, 774)
	pkt := AppendPacket(nil, body)

	if _, _, err := ParseHandshake(pkt); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
}

func TestVarIntRoundTrip(t *testing.T) {
	for _, v := range []int32{0, 1, 127, 128, 255, 25565, 774, 0x7FFFFFFF, -1, -2147483648} {
		enc := AppendVarInt(nil, v)
		if len(enc) != VarIntLen(v) {
			t.Errorf("VarIntLen(%d) = %d, encoded %d bytes", v, VarIntLen(v), len(enc))
		}
		got, err := NewReader(enc).ReadVarInt()
		if err != nil {
			t.Errorf("decoding %d: %v", v, err)
			continue
		}
		if got != v {
			t.Errorf("round trip of %d gave %d", v, got)
		}
	}
}

// FuzzParseHandshake asserts the one property that matters: no input, however
// hostile, may panic the parser. This runs against every client on the
// internet, so a panic is a remote denial of service.
func FuzzParseHandshake(f *testing.F) {
	f.Add(buildHandshake(774, "mc.example.com", 25565, StateStatus))
	f.Add(buildHandshake(0, "", 0, StateLogin))
	f.Add([]byte{0xFE, 0x01})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))
	f.Add([]byte{})
	f.Add([]byte{0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		h, n, err := ParseHandshake(data)
		if err != nil {
			return
		}
		if n < 0 || n > len(data) {
			t.Fatalf("consumed %d bytes of %d", n, len(data))
		}
		// Anything reported as parsed must be self-consistent.
		if len(h.Raw) != n {
			t.Fatalf("Raw is %d bytes but %d were consumed", len(h.Raw), n)
		}
		_ = h.CleanAddress()
	})
}
