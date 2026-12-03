package proxy

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/proxy/minecraft"
)

// statusRequest is the empty packet (id 0x00) a client sends before its ping.
func statusRequest() []byte { return minecraft.AppendPacket(nil, []byte{0x00}) }

// pingPacket is a ping (id 0x01) carrying an 8-byte token the server must echo.
func pingPacket(token uint64) []byte {
	body := []byte{0x01, 0, 0, 0, 0, 0, 0, 0, 0}
	for i := 0; i < 8; i++ {
		body[8-i] = byte(token >> (8 * i))
	}
	return minecraft.AppendPacket(nil, body)
}

func TestAnswerPingEchoesPong(t *testing.T) {
	const token = 0x0102030405060708

	cases := []struct {
		name    string
		pre     []byte // already read past the handshake
		onWire  []byte // sent by the client after we start answering
		wantErr bool
	}{
		{
			// The bug's real shape: the Status Request was NOT consumed with the
			// handshake, so it is still on the wire ahead of the ping. The old code
			// echoed it as a corrupt pong → client shows "No Connection".
			name:   "status request then ping, both on the wire",
			pre:    nil,
			onWire: append(statusRequest(), pingPacket(token)...),
		},
		{
			name:   "status request pipelined, ping on the wire",
			pre:    statusRequest(),
			onWire: pingPacket(token),
		},
		{
			name:   "everything pipelined into the handshake segment",
			pre:    append(statusRequest(), pingPacket(token)...),
			onWire: nil,
		},
		{
			name:   "status request already consumed, only the ping left",
			pre:    nil,
			onWire: pingPacket(token),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cli := net.Pipe()
			s := &Server{}

			done := make(chan struct{})
			go func() {
				s.answerPing(srv, tc.pre)
				srv.Close()
				close(done)
			}()

			_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
			if len(tc.onWire) > 0 {
				if _, err := cli.Write(tc.onWire); err != nil {
					t.Fatalf("writing client packets: %v", err)
				}
			}

			// The pong must be the ping echoed back verbatim: id 0x01 + token.
			got := make([]byte, 0, 16)
			buf := make([]byte, 32)
			for {
				n, err := cli.Read(buf)
				got = append(got, buf[:n]...)
				if err != nil {
					break
				}
				if len(got) >= len(pingPacket(token)) {
					break
				}
			}
			<-done

			want := pingPacket(token)
			if !bytes.Equal(got, want) {
				t.Fatalf("pong = %x, want the ping echoed verbatim %x", got, want)
			}
		})
	}
}
