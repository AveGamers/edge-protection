package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/AveGamers/edge-protection/internal/proxy/forward"
	"github.com/AveGamers/edge-protection/internal/proxy/minecraft"
)

// readHandshake reads exactly one handshake packet.
//
// It reads incrementally and re-parses, because a handshake can legitimately
// arrive split across segments. The loop is bounded by the read deadline the
// caller set and by MaxPacketSize, so a client that dribbles one byte at a
// time gets cut off rather than tying up a goroutine.
//
// It returns one handshake packet, its raw bytes, and
// any bytes already read past it (leftover). A client often pipelines the next
// packet — the Status Request, or the Login Start — into the same TCP segment;
// returning the leftover instead of discarding it is what lets the status ping
// answer correctly and a pipelined login reach the backend intact.
func readHandshake(conn net.Conn) (hs *minecraft.Handshake, raw, leftover []byte, err error) {
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 512)

	for {
		h, total, perr := minecraft.ParseHandshake(buf)
		if perr == nil {
			return h, h.Raw, append([]byte(nil), buf[total:]...), nil
		}

		// Anything other than "need more bytes" is final. In particular a
		// legacy ping or a malformed packet must not cause another read.
		var short minecraft.ErrShortRead
		if len(buf) > 0 && !isShortRead(perr, &short) {
			return nil, nil, nil, perr
		}
		if len(buf) >= minecraft.MaxPacketSize {
			return nil, nil, nil, fmt.Errorf("proxy: handshake exceeded %d bytes", minecraft.MaxPacketSize)
		}

		n, rerr := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			continue
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && len(buf) == 0 {
				return nil, nil, nil, io.EOF
			}
			return nil, nil, nil, rerr
		}
	}
}

// readLoginStart reads exactly one Login Start packet, incrementally like
// readHandshake so a packet split across segments is tolerated. It sets its own
// short read deadline: by this point the handshake deadline may be nearly spent,
// and a client that sends a handshake then stalls before its login must not be
// able to hold the goroutine open.
// readLoginStart reads one Login Start packet. pre holds any bytes already read
// past the handshake (a client may pipeline the login into the same segment);
// they are consumed first, then more is read from the connection as needed.
func readLoginStart(conn net.Conn, pre []byte) (*minecraft.LoginStart, error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := append(make([]byte, 0, len(pre)+256), pre...)
	tmp := make([]byte, 256)

	for {
		ls, _, err := minecraft.ParseLoginStart(buf)
		if err == nil {
			return ls, nil
		}
		var short minecraft.ErrShortRead
		if len(buf) > 0 && !isShortRead(err, &short) {
			return nil, err
		}
		if len(buf) >= minecraft.MaxPacketSize {
			return nil, fmt.Errorf("proxy: login start exceeded %d bytes", minecraft.MaxPacketSize)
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

func isShortRead(err error, target *minecraft.ErrShortRead) bool {
	if errors.As(err, target) {
		return true
	}
	// An empty or truncated buffer surfaces as an unexpected EOF before the
	// length prefix is even complete.
	return errors.Is(err, io.ErrUnexpectedEOF)
}

// handleStatus answers a server list ping.
//
// This is the path that matters most under attack. A ping is anonymous and
// costs the client nothing, so it is the cheapest way to generate load — and
// answering it from cache means a flood never reaches the backend at all.
func (s *Server) handleStatus(conn net.Conn, client netip.AddrPort, ip, host string,
	route *Route, hs *minecraft.Handshake, handshakeRaw, leftover []byte) {

	now := time.Now()
	if !s.statusLimit.Allow(ip, now) {
		s.Metrics.RateLimited.Add(1)
		s.record(ip, VerdictRateLimited, client)
		return
	}

	// The cached status carries whatever protocol the first pinger used; rewrite
	// it to this client's protocol so every version sees a matching entry rather
	// than an "outdated" one.
	proto := hs.ProtocolVersion

	payload, fresh, refresh := s.cache.Lookup(host, now)

	if fresh {
		s.Metrics.StatusCached.Add(1)
		s.reply(conn, withClientProtocol(payload, proto), leftover)
		return
	}

	if !refresh {
		// Another goroutine is fetching. Serve stale if we have it, otherwise
		// say nothing — better than piling onto a backend that is already
		// being asked.
		if payload != nil {
			s.Metrics.StatusCached.Add(1)
			s.reply(conn, withClientProtocol(payload, proto), leftover)
		}
		return
	}

	fetched, err := s.fetchStatus(route, handshakeRaw, client)
	if err != nil {
		s.cache.Fail(host)
		s.Metrics.BackendFail.Add(1)
		s.log.Debug("status fetch failed", "host", host, "backend", route.Backend, "err", err)
		// Serve the stale copy rather than showing players an offline server
		// over a transient backend problem.
		if payload != nil {
			s.reply(conn, withClientProtocol(payload, proto), leftover)
		}
		return
	}

	s.cache.Store(host, fetched, time.Now())
	s.Metrics.StatusFetch.Add(1)
	s.reply(conn, withClientProtocol(fetched, proto), leftover)
}

// reply sends the status response and then completes the ping/pong exchange.
// leftover holds any bytes already read past the handshake — the client's Status
// Request, and possibly its Ping, pipelined into the same segment.
func (s *Server) reply(conn net.Conn, status, leftover []byte) {
	s.writeStatus(conn, status)
	s.answerPing(conn, leftover)
}

// withClientProtocol rewrites the status JSON's version.protocol to the
// requesting client's protocol, so every client — whatever version it speaks —
// sees a matching entry instead of an "outdated" one. Only that field is
// touched; the backend's version name, MOTD, player counts and favicon pass
// through byte-for-byte. A cached status is fetched with whatever protocol the
// first pinger happened to use, so without this rewrite every other version
// would be shown the server as incompatible.
func withClientProtocol(status []byte, protocol int32) []byte {
	if protocol <= 0 || len(status) == 0 {
		return status // implausible protocol (scanner/legacy) — leave as fetched
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(status, &doc); err != nil {
		return status
	}
	ver := map[string]json.RawMessage{}
	if raw, ok := doc["version"]; ok {
		if err := json.Unmarshal(raw, &ver); err != nil {
			return status
		}
	}
	p, err := json.Marshal(protocol)
	if err != nil {
		return status
	}
	ver["protocol"] = p
	if doc["version"], err = json.Marshal(ver); err != nil {
		return status
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return status
	}
	return out
}

// fetchStatus asks the backend for a status response on the edge's behalf.
//
// The client's own handshake is replayed verbatim so the backend sees the
// hostname and protocol version the player used — a backend that serves
// different MOTDs per hostname keeps working.
func (s *Server) fetchStatus(route *Route, handshakeRaw []byte, client netip.AddrPort) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", route.Backend, s.cfg.BackendTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(s.cfg.BackendTimeout)
	_ = conn.SetDeadline(deadline)

	var out []byte
	if route.ProxyProtocol {
		local, lerr := forward.AddrPort(conn.LocalAddr())
		if lerr != nil {
			return nil, lerr
		}
		out, err = forward.AppendProxyV2(out, client, local)
		if err != nil {
			return nil, err
		}
	}
	out = append(out, handshakeRaw...)
	// Status request: an empty packet with id 0x00.
	out = minecraft.AppendPacket(out, []byte{0x00})

	if _, err := conn.Write(out); err != nil {
		return nil, err
	}
	return readStatusResponse(conn)
}

// readStatusResponse reads one status response packet from the backend.
func readStatusResponse(conn net.Conn) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)

	for {
		r := minecraft.NewReader(buf)
		length, err := r.ReadVarInt()
		if err == nil && length >= 0 && r.Remaining() >= int(length) {
			body := minecraft.NewReader(buf[r.Pos() : r.Pos()+int(length)])
			id, err := body.ReadVarInt()
			if err != nil {
				return nil, err
			}
			if id != 0x00 {
				return nil, fmt.Errorf("proxy: backend replied with packet id 0x%02x, expected 0x00", id)
			}
			// The JSON payload, still length-prefixed, ready to hand on.
			json, err := body.ReadString(1 << 20)
			if err != nil {
				return nil, err
			}
			return []byte(json), nil
		}
		if err == nil && int(length) > 1<<20 {
			return nil, fmt.Errorf("proxy: backend declared a %d byte status response", length)
		}
		if len(buf) > 1<<20 {
			return nil, fmt.Errorf("proxy: status response exceeded 1 MiB")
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

// writeStatus sends the status response packet.
//
// Best effort throughout: a client that has already left is the normal case
// under a flood, and treating it as an error would generate more log volume
// than the flood itself.
func (s *Server) writeStatus(conn net.Conn, json []byte) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	var body []byte
	body = minecraft.AppendVarInt(body, 0x00)
	body = minecraft.AppendString(body, string(json))
	_, _ = conn.Write(minecraft.AppendPacket(nil, body))
}

// answerPing completes the server-list ping so the client shows a latency
// instead of "No Connection".
//
// After the status response the client sends, in order, a Status Request
// (id 0x00, empty) and a Ping (id 0x01, 8-byte payload); it expects the Ping
// echoed back verbatim as the Pong. Either packet may already sit in pre — the
// bytes read past the handshake — or still be on the wire. The earlier code
// blindly echoed whatever bytes arrived first, so a not-yet-consumed Status
// Request got sent back as a corrupt Pong and the client showed no ping at all.
// Here we frame packets properly: skip the Status Request, echo the Ping.
func (s *Server) answerPing(conn net.Conn, pre []byte) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(pre), conn))

	// At most a couple of packets stand between us and the Ping; the loop is
	// bounded so a client that sends neither cannot keep the goroutine here.
	for i := 0; i < 4; i++ {
		body, err := readFramedPacket(br)
		if err != nil || len(body) == 0 {
			return
		}
		switch body[0] {
		case 0x00: // Status Request — nothing to answer, wait for the Ping
			continue
		case 0x01: // Ping → Pong: echo the same id + payload back
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write(minecraft.AppendPacket(nil, body))
			return
		default:
			return
		}
	}
}

// errBadPacket marks a length prefix that is missing, malformed, or larger than
// a server-list packet may legitimately be.
var errBadPacket = errors.New("proxy: malformed packet frame")

// readFramedPacket reads one length-prefixed packet and returns its body
// (the packet id followed by its payload).
func readFramedPacket(br *bufio.Reader) ([]byte, error) {
	length, err := readVarIntFrom(br)
	if err != nil {
		return nil, err
	}
	if length <= 0 || length > minecraft.MaxPacketSize {
		return nil, errBadPacket
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, err
	}
	return body, nil
}

// readVarIntFrom reads a Minecraft VarInt from a byte reader.
func readVarIntFrom(br *bufio.Reader) (int, error) {
	var value uint32
	var shift uint
	for i := 0; i < minecraft.MaxVarIntBytes; i++ {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		value |= uint32(b&0x7F) << shift
		if b&0x80 == 0 {
			return int(int32(value)), nil
		}
		shift += 7
	}
	return 0, errBadPacket
}

// softBlockNotice is shown to a player whose address is on a VPN/proxy/GeoIP
// list and whose username is not on the allow list.
const softBlockNotice = "Connection refused: VPN, proxy or blocked region. " +
	"Disable your VPN/proxy or ask to have your username allowed."

// writeLoginKick kicks a joining player with an arbitrary notice. In the login
// state a Disconnect is packet 0x00 carrying a JSON chat component.
func (s *Server) writeLoginKick(conn net.Conn, notice string) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(loginKick(notice))
}

func loginKick(notice string) []byte {
	chat, _ := json.Marshal(struct {
		Text string `json:"text"`
	}{notice})
	var body []byte
	body = minecraft.AppendVarInt(body, 0x00)
	body = minecraft.AppendString(body, string(chat))
	return minecraft.AppendPacket(nil, body)
}

// handleLogin admits a joining player and hands the connection to the backend.
func (s *Server) handleLogin(conn net.Conn, client netip.AddrPort, ip, host string,
	route *Route, handshakeRaw, leftover []byte) {

	if !s.loginLimit.Allow(ip, time.Now()) {
		s.Metrics.RateLimited.Add(1)
		s.record(ip, VerdictRateLimited, client)
		s.log.Debug("login rate limited", "client", ip, "host", host)
		return
	}

	// Soft-block layer: if the source address is on a VPN/proxy/GeoIP list, the
	// player is admitted only when their username is on the allow list. The
	// username is not known until the Login Start packet, which is why this
	// check lives here and not in the kernel filter. The address check is cheap
	// and the common case is "not soft-blocked", so only then do we pay the cost
	// of reading and replaying the login packet.
	// pipelined carries the bytes the client already sent past the handshake.
	// Normally that is the Login Start packet the backend still needs to see;
	// when we read it ourselves (soft-block check) it is consumed here instead
	// and replayed as loginStartRaw.
	pipelined := leftover
	var loginStartRaw []byte
	if s.cfg.Protection != nil && s.cfg.Protection.SoftBlocked(client.Addr()) {
		ls, err := readLoginStart(conn, leftover)
		if err != nil {
			switch {
			case isTimeout(err):
				s.Metrics.Timeouts.Add(1)
				s.record(ip, VerdictTimeout, client)
			case isDisconnect(err):
			default:
				s.Metrics.Malformed.Add(1)
				s.record(ip, VerdictMalformed, client)
			}
			s.log.Debug("login start read failed", "client", ip, "err", err)
			return
		}
		if !s.cfg.Protection.AllowedUser(ls.Name) {
			s.Metrics.SoftBlocked.Add(1)
			s.record(ip, VerdictSoftBlocked, client)
			s.writeLoginKick(conn, softBlockNotice)
			s.log.Debug("soft-blocked login", "client", ip, "host", host, "user", ls.Name)
			return
		}
		// Allowed despite the soft-block. We consumed the login packet (feeding
		// it any pipelined leftover), so it must be replayed to the backend after
		// the handshake — and the leftover must not be replayed a second time.
		loginStartRaw = ls.Raw
		pipelined = nil
		s.log.Debug("soft-block overridden by allowlist", "client", ip, "user", ls.Name)
	}

	backend, err := net.DialTimeout("tcp", route.Backend, s.cfg.BackendTimeout)
	if err != nil {
		s.Metrics.BackendFail.Add(1)
		s.log.Warn("backend unreachable", "backend", route.Backend, "host", host, "err", err)
		if route.OfflineMessage != "" {
			s.writeLoginKick(conn, route.OfflineMessage)
		}
		return
	}

	var prelude []byte
	if route.ProxyProtocol {
		local, lerr := forward.AddrPort(backend.LocalAddr())
		if lerr != nil {
			backend.Close()
			s.log.Warn("cannot determine local address", "err", lerr)
			return
		}
		prelude, err = forward.AppendProxyV2(prelude, client, local)
		if err != nil {
			backend.Close()
			s.log.Warn("cannot build PROXY header", "client", ip, "err", err)
			return
		}
	}
	// Replay the handshake we consumed, so the backend sees the stream exactly
	// as the client sent it. Then hand on whatever the client already pipelined
	// after it: either the Login Start we read ourselves (soft-block check), or
	// the raw leftover bytes we never touched — otherwise the backend would wait
	// for a login it never receives, or miss a login it already sent.
	prelude = append(prelude, handshakeRaw...)
	prelude = append(prelude, loginStartRaw...)
	prelude = append(prelude, pipelined...)

	_ = backend.SetWriteDeadline(time.Now().Add(s.cfg.BackendTimeout))
	if _, err := backend.Write(prelude); err != nil {
		backend.Close()
		s.Metrics.BackendFail.Add(1)
		s.log.Warn("writing prelude failed", "backend", route.Backend, "err", err)
		if route.OfflineMessage != "" {
			s.writeLoginKick(conn, route.OfflineMessage)
		}
		return
	}
	_ = backend.SetWriteDeadline(time.Time{})

	// Admission is over; clear the handshake deadline so the session is not
	// cut off mid-play.
	_ = conn.SetReadDeadline(time.Time{})

	s.Metrics.Forwarded.Add(1)
	var notice []byte
	if route.OfflineMessage != "" {
		notice = loginKick(route.OfflineMessage)
	}
	stats := forward.Relay(conn, backend, forward.Options{
		MaxDuration:      s.cfg.MaxConnDuration,
		Stop:             s.stop,
		EmptyCloseNotice: notice,
	})

	s.log.Debug("session ended", "client", ip, "host", host,
		"to_backend", stats.ToBackend, "to_client", stats.ToClient,
		"duration", stats.Duration.Round(time.Second))
}
