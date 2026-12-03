package minecraft

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// Status is a parsed server-list ping response.
type Status struct {
	Online  int    `json:"online"`
	Max     int    `json:"max"`
	Version string `json:"version"`
	MOTD    string `json:"motd"`
}

// statusJSON is the subset of the status response we care about. The MOTD field
// is polymorphic in the wild (a string or a chat object), so it is decoded
// loosely and flattened.
type statusJSON struct {
	Version struct {
		Name string `json:"name"`
	} `json:"version"`
	Players struct {
		Online int `json:"online"`
		Max    int `json:"max"`
	} `json:"players"`
	Description json.RawMessage `json:"description"`
}

// StatusPing performs a server-list ping and returns the parsed result.
//
// host is what goes in the handshake (the routing key); addr is where the
// connection is actually made. This mirrors mc-probe.py so the control plane
// can show player counts without a second tool. It uses only the status path
// (next-state 1), so it never creates a player session.
func StatusPing(addr, host string, timeout time.Duration) (Status, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return Status{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Handshake (protocol 767 is a modern release; the exact value does not
	// matter for a status ping) followed by the status request.
	var hs []byte
	hs = AppendVarInt(hs, 0x00)
	hs = AppendVarInt(hs, 767)
	hs = AppendString(hs, host)
	hs = append(hs, 0x63, 0xDD) // port 25565
	hs = AppendVarInt(hs, 1)

	out := AppendPacket(nil, hs)
	out = AppendPacket(out, []byte{0x00}) // status request
	if _, err := conn.Write(out); err != nil {
		return Status{}, err
	}

	json, err := readStatusJSON(conn)
	if err != nil {
		return Status{}, err
	}

	var parsed statusJSON
	if err := unmarshalStatus(json, &parsed); err != nil {
		return Status{}, err
	}
	return Status{
		Online:  parsed.Players.Online,
		Max:     parsed.Players.Max,
		Version: parsed.Version.Name,
		MOTD:    flattenMOTD(parsed.Description),
	}, nil
}

// readStatusJSON reads one status response packet and returns its JSON payload.
func readStatusJSON(conn net.Conn) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		r := NewReader(buf)
		length, err := r.ReadVarInt()
		if err == nil && length >= 0 && r.Remaining() >= int(length) {
			body := NewReader(buf[r.Pos() : r.Pos()+int(length)])
			if _, err := body.ReadVarInt(); err != nil { // packet id
				return nil, err
			}
			s, err := body.ReadString(1 << 20)
			if err != nil {
				return nil, err
			}
			return []byte(s), nil
		}
		if len(buf) > 1<<20 {
			return nil, fmt.Errorf("minecraft: status response exceeded 1 MiB")
		}
		n, rerr := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			continue
		}
		if rerr != nil {
			return nil, rerr
		}
	}
}

func unmarshalStatus(data []byte, dst *statusJSON) error {
	return json.Unmarshal(data, dst)
}

// flattenMOTD reduces the polymorphic description to a plain string. A full
// chat-component walk is not worth it here; the top-level text is enough for a
// dashboard line.
func flattenMOTD(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	// A bare string.
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	// A chat object with a "text" field.
	var obj struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj.Text
	}
	return ""
}
