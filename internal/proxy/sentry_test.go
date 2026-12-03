package proxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/proxy/minecraft"
)

// ---------------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------------

// fakeBackend stands in for gate. It answers status requests and counts how
// often it was contacted — that count is the whole point of the status cache.
type fakeBackend struct {
	ln       net.Listener
	motd     string
	contacts atomic.Int64
	sawProxy atomic.Bool
	proxySrc atomic.Value // netip.Addr
	closed   atomic.Bool
	wg       sync.WaitGroup
}

func newFakeBackend(t *testing.T, motd string) *fakeBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{ln: ln, motd: motd}
	b.wg.Add(1)
	go b.serve()
	t.Cleanup(func() {
		b.closed.Store(true)
		ln.Close()
		b.wg.Wait()
	})
	return b
}

func (b *fakeBackend) addr() string { return b.ln.Addr().String() }

func (b *fakeBackend) serve() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.contacts.Add(1)
		go b.handle(conn)
	}
}

func (b *fakeBackend) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	data := buf[:n]

	// PROXY v2 signature.
	if len(data) >= 16 && string(data[:12]) == "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A" {
		b.sawProxy.Store(true)
		fam := data[13]
		if fam == 0x11 && len(data) >= 28 {
			b.proxySrc.Store(netip.AddrFrom4([4]byte(data[16:20])))
			data = data[28:]
		} else if fam == 0x21 && len(data) >= 52 {
			b.proxySrc.Store(netip.AddrFrom16([16]byte(data[16:32])))
			data = data[52:]
		}
	}

	// Answer any status request with our MOTD.
	var body []byte
	body = minecraft.AppendVarInt(body, 0x00)
	body = minecraft.AppendString(body, `{"description":{"text":"`+b.motd+`"},"players":{"online":0,"max":20},"version":{"name":"test","protocol":774}}`)
	_, _ = conn.Write(minecraft.AppendPacket(nil, body))

	// Echo a ping if one follows.
	m, err := conn.Read(buf)
	if err == nil && m > 0 {
		_, _ = conn.Write(buf[:m])
	}
	_ = data
}

// recordingBlocklist captures what the sentry pushes down to the kernel.
type recordingBlocklist struct {
	mu      sync.Mutex
	blocked []netip.Prefix
}

func (b *recordingBlocklist) Block(p netip.Prefix, _ time.Duration, _ uint8) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocked = append(b.blocked, p)
	return nil
}

// sendMalformed opens a connection and sends a frame with a wrong packet id.
func sendMalformed(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{0x05, 0x01, 0x02, 0x03, 0x04, 0x05})
	_, _ = io.ReadAll(conn)
}

func (b *recordingBlocklist) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.blocked)
}

// startSentry launches a server on a random port.
func startSentry(t *testing.T, cfg Config) *Server {
	t.Helper()
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.ListenAndServe(ctx) }()

	select {
	case <-s.Ready():
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("sentry did not bind within 3s")
	}
	t.Cleanup(cancel)
	return s
}

// ---------------------------------------------------------------------------
// Client helpers
// ---------------------------------------------------------------------------

func handshakePacket(protocol int32, host string, port uint16, next int32) []byte {
	var body []byte
	body = minecraft.AppendVarInt(body, 0x00)
	body = minecraft.AppendVarInt(body, protocol)
	body = minecraft.AppendString(body, host)
	body = append(body, byte(port>>8), byte(port))
	body = minecraft.AppendVarInt(body, next)
	return minecraft.AppendPacket(nil, body)
}

// statusPing performs a full server list ping and returns the MOTD JSON.
func statusPing(t *testing.T, addr, host string) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	out := handshakePacket(774, host, 25565, minecraft.StateStatus)
	out = minecraft.AppendPacket(out, []byte{0x00})
	if _, err := conn.Write(out); err != nil {
		return "", err
	}

	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			r := minecraft.NewReader(buf)
			length, lerr := r.ReadVarInt()
			if lerr == nil && r.Remaining() >= int(length) {
				body := minecraft.NewReader(buf[r.Pos() : r.Pos()+int(length)])
				if _, err := body.ReadVarInt(); err != nil {
					return "", err
				}
				return body.ReadString(1 << 20)
			}
			continue
		}
		if err != nil {
			return "", err
		}
	}
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

func TestCatchAllRouteIsRejected(t *testing.T) {
	// The hole this whole component exists to close. It must be impossible to
	// configure, not merely discouraged.
	_, err := NewServer(Config{
		Listen: "127.0.0.1:0",
		Routes: []Route{{Hosts: []string{"*"}, Backend: "10.0.0.1:25565"}},
	})
	if err == nil {
		t.Fatal(`a "*" route was accepted`)
	}
	if !strings.Contains(err.Error(), "rejected by design") {
		t.Errorf("error should explain why, got: %v", err)
	}
}

func TestRouterPrefersExactOverWildcard(t *testing.T) {
	r, err := newRouter([]Route{
		{Hosts: []string{"*.example.com"}, Backend: "wild:1"},
		{Hosts: []string{"mc.example.com"}, Backend: "exact:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.lookup("mc.example.com"); got == nil || got.Backend != "exact:1" {
		t.Errorf("exact match must win, got %v", got)
	}
	if got := r.lookup("other.example.com"); got == nil || got.Backend != "wild:1" {
		t.Errorf("wildcard should match, got %v", got)
	}
	if got := r.lookup("example.com"); got != nil {
		t.Error("the bare domain must not match *.example.com")
	}
}

func TestDuplicateHostRejected(t *testing.T) {
	_, err := newRouter([]Route{
		{Hosts: []string{"mc.example.com"}, Backend: "a:1"},
		{Hosts: []string{"MC.Example.COM"}, Backend: "b:1"},
	})
	if err == nil {
		t.Fatal("the same host on two routes was accepted; which one wins would be arbitrary")
	}
}

func TestUnknownHostIsRejectedNotForwarded(t *testing.T) {
	backend := newFakeBackend(t, "Should never be reached")
	s := startSentry(t, Config{
		Routes: []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
	})

	if _, err := statusPing(t, s.Addr().String(), "erfunden.example.com"); err == nil {
		t.Fatal("an unknown hostname got an answer")
	}
	if n := backend.contacts.Load(); n != 0 {
		t.Errorf("backend was contacted %d times for an unknown hostname", n)
	}
	if s.Metrics.UnknownHost.Load() != 1 {
		t.Errorf("UnknownHost = %d, want 1", s.Metrics.UnknownHost.Load())
	}
}

func TestHostnameNormalisationCannotBypassTheAllowlist(t *testing.T) {
	// Every variant reaches the same backend on a real server. If the sentry
	// matched only the literal string, all but the first would be a bypass.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes: []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
	})

	for _, host := range []string{
		"mc.example.com",
		"MC.EXAMPLE.COM",
		"mc.example.com.",
		"mc.example.com\x00FML\x00",
	} {
		if _, err := statusPing(t, s.Addr().String(), host); err != nil {
			t.Errorf("%q was rejected: %v", host, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Status cache
// ---------------------------------------------------------------------------

func TestPingFloodNeverReachesTheBackend(t *testing.T) {
	// The single most important property of this component. A status ping is
	// anonymous and free to send, so it is the cheapest way to generate load.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:      []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		StatusTTL:   time.Minute,
		StatusRate:  0, // limiter off, so the cache is what is under test
		StatusBurst: 0,
	})

	const pings = 200
	for i := 0; i < pings; i++ {
		if _, err := statusPing(t, s.Addr().String(), "mc.example.com"); err != nil {
			t.Fatalf("ping %d failed: %v", i+1, err)
		}
	}

	if n := backend.contacts.Load(); n != 1 {
		t.Errorf("%d pings reached the backend %d times, want exactly 1", pings, n)
	}
	if s.Metrics.StatusCached.Load() != pings-1 {
		t.Errorf("StatusCached = %d, want %d", s.Metrics.StatusCached.Load(), pings-1)
	}
}

func TestConcurrentPingsDoNotStampedeTheBackend(t *testing.T) {
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:    []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		StatusTTL: time.Minute,
	})

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = statusPing(t, s.Addr().String(), "mc.example.com")
		}()
	}
	wg.Wait()

	// Without herd suppression this would be close to 64.
	if n := backend.contacts.Load(); n > 3 {
		t.Errorf("64 concurrent pings reached the backend %d times", n)
	}
}

func TestStaleAnswerServedWhenBackendIsDown(t *testing.T) {
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:         []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		StatusTTL:      50 * time.Millisecond,
		StatusStaleFor: time.Minute,
		BackendTimeout: 200 * time.Millisecond,
	})

	first, err := statusPing(t, s.Addr().String(), "mc.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first, "Main") {
		t.Fatalf("unexpected MOTD: %s", first)
	}

	// Take the backend away and let the entry go stale.
	backend.closed.Store(true)
	backend.ln.Close()
	time.Sleep(100 * time.Millisecond)

	// Players should still see the server, not an offline entry.
	got, err := statusPing(t, s.Addr().String(), "mc.example.com")
	if err != nil {
		t.Fatalf("no answer while the backend was down: %v", err)
	}
	if !strings.Contains(got, "Main") {
		t.Errorf("stale MOTD not served, got %s", got)
	}
}

// ---------------------------------------------------------------------------
// Rate limiting and scoring
// ---------------------------------------------------------------------------

func TestStatusAndLoginHaveSeparateBudgets(t *testing.T) {
	// If they shared one, a ping flood would consume the budget real players
	// need to join — which is exactly the attack.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:      []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		StatusRate:  0.0001, // effectively exhausted after the burst
		StatusBurst: 2,
		LoginRate:   100,
		LoginBurst:  100,
		StatusTTL:   time.Minute,
	})

	for i := 0; i < 10; i++ {
		_, _ = statusPing(t, s.Addr().String(), "mc.example.com")
	}
	if s.Metrics.RateLimited.Load() == 0 {
		t.Fatal("status limiter never engaged")
	}

	// A login must still get through.
	conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(handshakePacket(774, "mc.example.com", 25565, minecraft.StateLogin)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)

	if s.Metrics.Forwarded.Load() == 0 {
		t.Error("login was refused although its own budget was untouched")
	}
}

func TestRepeatedOffencesPushToTheBlocklist(t *testing.T) {
	backend := newFakeBackend(t, "Main")
	bl := &recordingBlocklist{}
	s := startSentry(t, Config{
		Routes:     []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		Blocklist:  bl,
		BlockAfter: 5,
		BlockFor:   time.Hour,
	})

	for i := 0; i < 5; i++ {
		sendMalformed(t, s.Addr().String())
	}
	deadline := time.Now().Add(2 * time.Second)
	for bl.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if bl.count() != 1 {
		t.Fatalf("blocklist received %d entries, want 1", bl.count())
	}
	if !bl.blocked[0].Addr().IsLoopback() {
		t.Errorf("blocked %s, expected the loopback client", bl.blocked[0])
	}
	if s.Metrics.Blocked.Load() != 1 {
		t.Errorf("Blocked = %d, want 1", s.Metrics.Blocked.Load())
	}
}

func TestSingleOffenceDoesNotBlock(t *testing.T) {
	// One bad connection is noise: a scanner, a misconfigured client, a
	// player on a flaky link. Blocking on it would ban real people.
	backend := newFakeBackend(t, "Main")
	bl := &recordingBlocklist{}
	s := startSentry(t, Config{
		Routes:     []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		Blocklist:  bl,
		BlockAfter: 5,
	})

	sendMalformed(t, s.Addr().String())
	time.Sleep(100 * time.Millisecond)

	if bl.count() != 0 {
		t.Errorf("a single offence caused a block")
	}
	_ = s
}

// ---------------------------------------------------------------------------
// Abuse resistance
// ---------------------------------------------------------------------------

func TestSlowlorisIsCutOff(t *testing.T) {
	// A client that sends nothing must not hold a socket indefinitely.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:           []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		HandshakeTimeout: 200 * time.Millisecond,
	})

	conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Send one byte and then stall.
	_, _ = conn.Write([]byte{0x10})

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	_, err = conn.Read(make([]byte, 1))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("stalled client got a response")
	}
	if elapsed > 2*time.Second {
		t.Errorf("connection held for %s, handshake timeout was 200ms", elapsed)
	}
	if s.Metrics.Timeouts.Load() == 0 {
		t.Error("timeout was not counted")
	}
}

func TestMalformedHandshakeIsRejected(t *testing.T) {
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes: []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
	})

	for _, payload := range [][]byte{
		repeatByte(0xFF, 64),                 // varint bomb
		{0x05, 0x01, 0x02, 0x03, 0x04, 0x05}, // wrong packet id
		{0x02, 0x00, 0x00},                   // truncated fields
	} {
		conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(payload)
		_, _ = io.ReadAll(conn)
		conn.Close()
	}

	if backend.contacts.Load() != 0 {
		t.Errorf("malformed handshakes reached the backend %d times", backend.contacts.Load())
	}
	if s.Metrics.Malformed.Load() == 0 && s.Metrics.Timeouts.Load() == 0 {
		t.Error("no malformed handshake was counted")
	}
}

func TestConcurrencyCapPerSource(t *testing.T) {
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:           []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		MaxPerSource:     3,
		HandshakeTimeout: 2 * time.Second,
	})

	// Open connections without completing a handshake so they stay occupied.
	var conns []net.Conn
	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", s.Addr().String(), time.Second)
		if err != nil {
			break
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)

	if s.Metrics.TooManyConns.Load() == 0 {
		t.Error("concurrency cap never engaged")
	}
}

// ---------------------------------------------------------------------------
// Forwarding
// ---------------------------------------------------------------------------

func TestLoginForwardsWithRealClientAddress(t *testing.T) {
	// Without PROXY protocol the backend sees every player as the edge, which
	// breaks bans, per-player limits and makes the edge look like the
	// attacker during an incident.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes: []Route{{
			Hosts:         []string{"mc.example.com"},
			Backend:       backend.addr(),
			ProxyProtocol: true,
		}},
	})

	conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(handshakePacket(774, "mc.example.com", 25565, minecraft.StateLogin)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	if !backend.sawProxy.Load() {
		t.Fatal("backend did not receive a PROXY header")
	}
	src, _ := backend.proxySrc.Load().(netip.Addr)
	if !src.IsLoopback() {
		t.Errorf("PROXY header carried %s, expected the loopback client", src)
	}
	if s.Metrics.Forwarded.Load() != 1 {
		t.Errorf("Forwarded = %d, want 1", s.Metrics.Forwarded.Load())
	}
}

func TestBackendUnreachableIsHandled(t *testing.T) {
	s := startSentry(t, Config{
		Routes:         []Route{{Hosts: []string{"mc.example.com"}, Backend: "127.0.0.1:1"}},
		BackendTimeout: 200 * time.Millisecond,
	})

	conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write(handshakePacket(774, "mc.example.com", 25565, minecraft.StateLogin))
	_, _ = io.ReadAll(conn)

	if s.Metrics.BackendFail.Load() == 0 {
		t.Error("unreachable backend was not counted")
	}
}

func TestLegacyPingCountedSeparately(t *testing.T) {
	// An old client is not an attacker. Counting it as malformed would
	// pollute the signal we use to decide who to block.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes: []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
	})

	conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{0xFE, 0x01})
	_, _ = io.ReadAll(conn)
	conn.Close()
	time.Sleep(100 * time.Millisecond)

	if s.Metrics.LegacyPing.Load() != 1 {
		t.Errorf("LegacyPing = %d, want 1", s.Metrics.LegacyPing.Load())
	}
	if s.Metrics.Malformed.Load() != 0 {
		t.Errorf("legacy ping was counted as malformed")
	}
}

func TestSplitHandshakeIsAccepted(t *testing.T) {
	// A handshake split across segments is normal TCP behaviour. Rejecting it
	// would drop legitimate players on unusual paths.
	backend := newFakeBackend(t, "Main")
	s := startSentry(t, Config{
		Routes:           []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		HandshakeTimeout: 3 * time.Second,
		StatusTTL:        time.Minute,
	})

	conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	pkt := handshakePacket(774, "mc.example.com", 25565, minecraft.StateStatus)
	for _, b := range pkt {
		if _, err := conn.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := conn.Write(minecraft.AppendPacket(nil, []byte{0x00})); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("split handshake got no answer: %v", err)
	}
}

// repeatByte returns n copies of b.
func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// ---------------------------------------------------------------------------
// Regression: the self-lockout from the first cutover
// ---------------------------------------------------------------------------

func TestRateLimitingNeverCausesABlock(t *testing.T) {
	// During the first cutover, forty status pings from the operator's own
	// machine ran into the status limiter. Every rejection was counted as an
	// offence, the address was pushed into the XDP blocklist, and since the
	// blocklist drops a source on every port that took SSH with it.
	//
	// Being rate limited means the mitigation already worked. Escalating it to
	// a full address ban punishes enthusiastic clients, shared NAT exits and
	// monitoring probes alike.
	backend := newFakeBackend(t, "Main")
	bl := &recordingBlocklist{}
	s := startSentry(t, Config{
		Routes:      []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		Blocklist:   bl,
		BlockAfter:  3,
		BlockFor:    time.Hour,
		StatusRate:  0.0001,
		StatusBurst: 1,
		StatusTTL:   time.Minute,
	})

	for i := 0; i < 30; i++ {
		_, _ = statusPing(t, s.Addr().String(), "mc.example.com")
	}
	time.Sleep(200 * time.Millisecond)

	if s.Metrics.RateLimited.Load() == 0 {
		t.Fatal("the limiter never engaged, so this test proves nothing")
	}
	if bl.count() != 0 {
		t.Fatalf("rate limiting caused %d blocks; it must never block", bl.count())
	}
}

func TestNeverBlockPrefixesAreExempt(t *testing.T) {
	// A management network must stay reachable no matter how its traffic
	// looks. Locking the operator out of the box they administer is a worse
	// outcome than anything the blocklist prevents.
	backend := newFakeBackend(t, "Main")
	bl := &recordingBlocklist{}
	s := startSentry(t, Config{
		Routes:     []Route{{Hosts: []string{"mc.example.com"}, Backend: backend.addr()}},
		Blocklist:  bl,
		BlockAfter: 3,
		BlockFor:   time.Hour,
		NeverBlock: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
		},
	})

	// Malformed handshakes are normally blockable.
	for i := 0; i < 10; i++ {
		sendMalformed(t, s.Addr().String())
	}
	time.Sleep(200 * time.Millisecond)

	if s.Metrics.Malformed.Load() == 0 {
		t.Fatal("no offence was recorded, so the exemption is untested")
	}
	if bl.count() != 0 {
		t.Fatalf("an exempt prefix was blocked %d times", bl.count())
	}
}

func TestOnlyHostileVerdictsAreBlockable(t *testing.T) {
	// Documents the policy in one place, so a future change to the verdict
	// list has to be deliberate.
	blockable := map[Verdict]bool{
		VerdictMalformed: true,

		VerdictUnknownHost:   false, // stale DNS or a typo in the server address
		VerdictTooManyConns:  false, // shared NAT; the cap already refused it
		VerdictRateLimited:   false, // mitigation already worked
		VerdictTimeout:       false, // a slow link is not an attack
		VerdictLegacyPing:    false, // an old client is not an attacker
		VerdictBackendFail:   false, // our problem, not the client's
		VerdictSoftBlocked:   false, // policy, not evidence of an attack
		VerdictForwarded:     false,
		VerdictStatusCached:  false,
		VerdictStatusFetched: false,
	}
	for v, want := range blockable {
		if got := isBlockable(v); got != want {
			t.Errorf("blockable(%s) = %v, want %v", v, got, want)
		}
	}
}

func TestIPv6OffencesAreGroupedPer64(t *testing.T) {
	bl := &recordingBlocklist{}
	srv, err := NewServer(Config{
		Listen:     "127.0.0.1:0",
		Routes:     []Route{{Hosts: []string{"mc.example.com"}, Backend: "127.0.0.1:1"}},
		Blocklist:  bl,
		BlockAfter: 3,
		NeverBlock: []netip.Prefix{netip.MustParsePrefix("2001:db8:1:0::5/128")},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"[2001:db8:0:1::1]:1", "[2001:db8:0:1::2]:1", "[2001:db8:0:1:ffff::3]:1"} {
		ap := netip.MustParseAddrPort(a)
		srv.record(ap.Addr().String(), VerdictMalformed, ap)
	}
	if bl.count() != 1 || bl.blocked[0] != netip.MustParsePrefix("2001:db8:0:1::/64") {
		t.Fatalf("rotating within a /64 was not blocked as one: %v", bl.blocked)
	}

	// A /64 that contains a protected address is not blocked as a whole.
	for i := 0; i < 3; i++ {
		ap := netip.MustParseAddrPort("[2001:db8:1:0::9]:1")
		srv.record(ap.Addr().String(), VerdictMalformed, ap)
	}
	if bl.count() != 2 || bl.blocked[1] != netip.MustParsePrefix("2001:db8:1::9/128") {
		t.Fatalf("protected /64 was widened: %v", bl.blocked)
	}
}

func TestSetRoutesSwapsTable(t *testing.T) {
	a := newFakeBackend(t, "A")
	b := newFakeBackend(t, "B")
	s := startSentry(t, Config{Routes: []Route{{Hosts: []string{"a.example.com"}, Backend: a.addr()}}})

	if _, err := statusPing(t, s.Addr().String(), "b.example.com"); err == nil {
		t.Fatal("unknown host answered before reload")
	}
	if err := s.SetRoutes([]Route{{Hosts: []string{"b.example.com"}, Backend: b.addr()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := statusPing(t, s.Addr().String(), "b.example.com"); err != nil {
		t.Fatalf("new route not served after reload: %v", err)
	}
	// Emptying the table (last Java service removed) stops routing live.
	if err := s.SetRoutes(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := statusPing(t, s.Addr().String(), "b.example.com"); err == nil {
		t.Error("host answered after the route table was emptied")
	}
}

func TestOfflineMessageWhenBackendDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A backend that accepts and closes without a byte, like gate with its
	// server offline.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, io.LimitReader(c, 1))
				c.Close()
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })

	for _, backend := range []string{ln.Addr().String(), "127.0.0.1:1"} {
		s := startSentry(t, Config{
			Routes:         []Route{{Hosts: []string{"mc.example.com"}, Backend: backend, OfflineMessage: "§cMaintenance \\ \"soon\"\nback later"}},
			BackendTimeout: 200 * time.Millisecond,
		})
		conn, err := net.DialTimeout("tcp", s.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(handshakePacket(774, "mc.example.com", 25565, minecraft.StateLogin))
		got, _ := io.ReadAll(conn)
		conn.Close()
		if !bytes.Equal(got, loginKick("§cMaintenance \\ \"soon\"\nback later")) {
			t.Errorf("backend %s: got %q, want the offline kick", backend, got)
		}
	}
}

func TestConnectAndCloseIsNotMalformed(t *testing.T) {
	bl := &recordingBlocklist{}
	s := startSentry(t, Config{
		Routes:     []Route{{Hosts: []string{"mc.example.com"}, Backend: "127.0.0.1:1"}},
		Blocklist:  bl,
		BlockAfter: 2,
	})
	for i := 0; i < 5; i++ {
		c, err := net.Dial("tcp", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if s.Metrics.Malformed.Load() != 0 || bl.count() != 0 {
		t.Errorf("health-check style connects counted: malformed=%d blocks=%d", s.Metrics.Malformed.Load(), bl.count())
	}
}

func TestRouterPrefersMostSpecificWildcard(t *testing.T) {
	r, err := newRouter([]Route{
		{Hosts: []string{"*.example.com"}, Backend: "a:1"},
		{Hosts: []string{"*.lobby.example.com"}, Backend: "b:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.lookup("x.lobby.example.com"); got == nil || got.Backend != "b:1" {
		t.Errorf("lookup picked %+v, want the lobby route", got)
	}
}

// A node without a Java service renders no routes; that must load and reject
// every host instead of blocking the whole apply.
func TestEmptyRoutesRejectEverything(t *testing.T) {
	fc, err := ParseFile([]byte("listen: 127.0.0.1:25565\n"), "x.yml")
	if err != nil {
		t.Fatalf("ParseFile without routes: %v", err)
	}
	s, err := NewServer(fc.ToConfig())
	if err != nil {
		t.Fatalf("NewServer without routes: %v", err)
	}
	if err := s.SetRoutes(nil); err != nil {
		t.Fatalf("SetRoutes(nil): %v", err)
	}
	if rt := s.routes.Load().lookup("play.example.org"); rt != nil {
		t.Fatalf("empty table routed a host: %+v", rt)
	}
}
