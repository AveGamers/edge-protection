package minecraft

import (
	"errors"
	"testing"
)

// framedLoginStart builds a Login Start packet for name.
func framedLoginStart(name string) []byte {
	var body []byte
	body = AppendVarInt(body, 0x00) // packet id
	body = AppendString(body, name)
	return AppendPacket(nil, body)
}

func TestParseLoginStart(t *testing.T) {
	buf := framedLoginStart("Notch")
	ls, n, err := ParseLoginStart(buf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if ls.Name != "Notch" {
		t.Errorf("name = %q, want Notch", ls.Name)
	}
	if n != len(buf) {
		t.Errorf("consumed %d, want %d", n, len(buf))
	}
	if string(ls.Raw) != string(buf) {
		t.Errorf("Raw does not match the input packet")
	}
}

func TestParseLoginStartShortRead(t *testing.T) {
	buf := framedLoginStart("Notch")
	// Feed it one byte short: must report ErrShortRead, not a malformed error,
	// so the caller waits for the rest of a split packet.
	_, _, err := ParseLoginStart(buf[:len(buf)-1])
	var short ErrShortRead
	if !errors.As(err, &short) {
		t.Fatalf("err = %v, want ErrShortRead", err)
	}
}

func TestParseLoginStartRejectsWrongID(t *testing.T) {
	var body []byte
	body = AppendVarInt(body, 0x01) // wrong packet id
	body = AppendString(body, "Notch")
	buf := AppendPacket(nil, body)
	if _, _, err := ParseLoginStart(buf); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

func TestParseLoginStartRejectsOversizedName(t *testing.T) {
	var body []byte
	body = AppendVarInt(body, 0x00)
	// 17 chars — over the 16-char cap.
	body = AppendString(body, "aaaaaaaaaaaaaaaaa")
	buf := AppendPacket(nil, body)
	if _, _, err := ParseLoginStart(buf); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
