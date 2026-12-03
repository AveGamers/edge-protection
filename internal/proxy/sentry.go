// Package proxy implements edge-sentry: the layer 7 admission proxy that sits
// in front of the real Minecraft proxy.
//
// Its whole job is to decide, as cheaply as possible, whether a connection
// deserves to reach the backend — and to answer the ones that do not without
// involving anybody else.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AveGamers/edge-protection/internal/posture"
	"github.com/AveGamers/edge-protection/internal/proxy/forward"
	"github.com/AveGamers/edge-protection/internal/proxy/minecraft"
	"github.com/AveGamers/edge-protection/internal/proxy/policy"
)

// Route maps a hostname pattern to a backend.
type Route struct {
	// Hosts are exact names or "*.example.com" wildcards. A bare "*" is not
	// accepted — an unmatched hostname must be rejected, never forwarded.
	Hosts []string

	// Backend is the address to forward to.
	Backend string

	// ProxyProtocol prepends a PROXY v2 header so the backend sees the real
	// client address.
	ProxyProtocol bool

	// OfflineMessage is shown to a joining Java player when the backend is
	// unreachable or closes before sending anything. Empty closes silently.
	OfflineMessage string
}

// Config configures a Server.
type Config struct {
	// Listen is the public bind address.
	Listen string

	Routes []Route

	// HandshakeTimeout bounds how long a client may take to send its
	// handshake. This is the slowloris control: without it a client can hold
	// a connection open indefinitely by sending nothing.
	HandshakeTimeout time.Duration

	// BackendTimeout bounds dialling the backend.
	BackendTimeout time.Duration

	// MaxConnDuration caps a relayed session's lifetime. Zero disables it.
	MaxConnDuration time.Duration

	// StatusRate and StatusBurst limit server list pings per client address.
	StatusRate, StatusBurst float64

	// LoginRate and LoginBurst limit join attempts per client address.
	// Deliberately separate from status: a ping flood must not consume the
	// budget real players need to join.
	LoginRate, LoginBurst float64

	// MaxPerSource caps concurrent connections from one address. Zero means
	// unlimited.
	MaxPerSource int64

	// StatusTTL is how long a cached ping response stays fresh.
	StatusTTL time.Duration

	// StatusStaleFor is how long an expired response may still be served when
	// the backend cannot be reached.
	StatusStaleFor time.Duration

	// Blocklist receives addresses that misbehave repeatedly, so the kernel
	// can drop them before they cost a socket. Optional.
	Blocklist Blocklist

	// BlockAfter is how many rejections from one address trigger a block.
	// Zero disables scoring.
	BlockAfter int

	// BlockFor is how long such a block lasts.
	BlockFor time.Duration

	// NeverBlock lists prefixes that must never be pushed to the blocklist.
	//
	// This exists because the blocklist drops a source address on *every*
	// port, SSH included. Without an exemption, an administrator testing the
	// edge from their own machine can lock themselves out of it — which is
	// exactly what happened during the first cutover, and cost an hour of
	// waiting for a TTL to expire.
	//
	// Management networks belong here. So does any monitoring system whose
	// probes might look like abuse.
	NeverBlock []netip.Prefix

	// Protection is the L7 soft-block layer (VPN/proxy/GeoIP) with a username
	// override. When nil, no soft-block check happens. It runs here rather than
	// in the kernel filter because a username — the thing that can override a
	// block — is only known once the login packet is read.
	Protection Protection

	// Events, when set, receives one structured record per hostile verdict —
	// separate from the operational log, and always emitted regardless of log
	// level. It is the machine-readable feed a log-based analyser (CrowdSec)
	// consumes to learn from the L7 layer. Exempt sources are never emitted, so
	// a management network cannot get itself banned.
	Events *slog.Logger

	Logger *slog.Logger
}

// Blocklist is the escape hatch into the kernel filter.
//
// Deciding in userspace costs a socket, a goroutine and a round trip. Once an
// address has proven itself hostile, the XDP layer can drop its packets for a
// fraction of that — so repeated offenders are pushed down a layer.
type Blocklist interface {
	Block(prefix netip.Prefix, ttl time.Duration, reason uint8) error
}

// Verdict describes what happened to a connection, for metrics and logs.
type Verdict string

const (
	VerdictForwarded     Verdict = "forwarded"
	VerdictStatusCached  Verdict = "status-cached"
	VerdictStatusFetched Verdict = "status-fetched"
	VerdictUnknownHost   Verdict = "unknown-host"
	VerdictMalformed     Verdict = "malformed"
	VerdictLegacyPing    Verdict = "legacy-ping"
	VerdictRateLimited   Verdict = "rate-limited"
	VerdictTooManyConns  Verdict = "too-many-conns"
	VerdictTimeout       Verdict = "timeout"
	VerdictBackendFail   Verdict = "backend-unreachable"
	VerdictSoftBlocked   Verdict = "soft-blocked"
)

// Metrics counts verdicts.
type Metrics struct {
	Accepted     atomic.Int64
	Forwarded    atomic.Int64
	StatusCached atomic.Int64
	StatusFetch  atomic.Int64
	UnknownHost  atomic.Int64
	Malformed    atomic.Int64
	LegacyPing   atomic.Int64
	RateLimited  atomic.Int64
	TooManyConns atomic.Int64
	Timeouts     atomic.Int64
	BackendFail  atomic.Int64
	Blocked      atomic.Int64
	SoftBlocked  atomic.Int64
}

// Server is the admission proxy.
type Server struct {
	cfg    Config
	log    *slog.Logger
	routes atomic.Pointer[router]
	stop   chan struct{} // closed on shutdown; ends relayed sessions

	events *slog.Logger // hostile-verdict feed for CrowdSec; nil when disabled

	statusLimit *policy.Limiter
	loginLimit  *policy.Limiter
	cache       *policy.StatusCache

	mu       sync.Mutex
	perIP    map[string]int64 // concurrent connections
	offences map[string]int   // rejections since last block

	Metrics Metrics

	// listener is written once ListenAndServe has bound and read by Addr from
	// other goroutines, so it needs the mutex like everything else here.
	listener net.Listener
	ready    chan struct{}
	readyOne sync.Once

	wg sync.WaitGroup
}

// Defaults chosen to be forgiving. A filter that rejects legitimate players is
// worse than one that lets an attacker through, because the attacker is
// already handled a layer down.
const (
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultBackendTimeout   = 5 * time.Second
	DefaultStatusTTL        = 10 * time.Second
	DefaultStatusStaleFor   = 2 * time.Minute
)

// NewServer builds a Server. It validates the routes, because a route table
// with a catch-all in it defeats the entire point of the component.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		return nil, errors.New("proxy: no listen address")
	}
	// No routes is valid: a node without a Java service rejects every
	// connection as an unknown host.
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.BackendTimeout <= 0 {
		cfg.BackendTimeout = DefaultBackendTimeout
	}
	if cfg.StatusTTL <= 0 {
		cfg.StatusTTL = DefaultStatusTTL
	}
	if cfg.StatusStaleFor <= 0 {
		cfg.StatusStaleFor = DefaultStatusStaleFor
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	r, err := newRouter(cfg.Routes)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:         cfg,
		log:         cfg.Logger,
		events:      cfg.Events,
		stop:        make(chan struct{}),
		statusLimit: policy.NewLimiter(cfg.StatusRate, cfg.StatusBurst, 200_000, 10*time.Minute),
		loginLimit:  policy.NewLimiter(cfg.LoginRate, cfg.LoginBurst, 200_000, 10*time.Minute),
		cache:       policy.NewStatusCache(cfg.StatusTTL, cfg.StatusStaleFor),
		perIP:       make(map[string]int64),
		offences:    make(map[string]int),
		ready:       make(chan struct{}),
	}
	s.routes.Store(r)
	return s, nil
}

// SetRoutes swaps the route table in place. Sessions already admitted keep
// their backend; new connections use the new table.
func (s *Server) SetRoutes(routes []Route) error {
	r, err := newRouter(routes)
	if err != nil {
		return err
	}
	s.routes.Store(r)
	s.log.Info("routes reloaded", "routes", len(routes))
	return nil
}

// ListenAndServe accepts connections until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("proxy: listening on %s: %w", s.cfg.Listen, err)
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	s.readyOne.Do(func() { close(s.ready) })

	s.log.Info("edge-sentry listening", "addr", ln.Addr().String(), "routes", len(s.cfg.Routes))

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		close(s.stop)
	}()

	// Periodic housekeeping: reclaim limiter and cache memory that pressure
	// alone would only free once it is already a problem.
	go s.housekeep(ctx)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			// A transient accept failure (out of file descriptors, for
			// instance) must not kill the listener — that would turn a
			// resource spike into an outage.
			s.log.Warn("accept failed", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.Metrics.Accepted.Add(1)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}

	s.wg.Wait()
	return nil //nolint:nilerr // accept errors after ctx cancellation are the shutdown itself
}

// Addr returns the bound address, or nil before ListenAndServe has bound.
// Useful when listening on port 0.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Ready is closed once the listener is bound. Callers that need the address —
// tests on port 0, a supervisor waiting to report readiness — should wait on
// this rather than polling Addr.
func (s *Server) Ready() <-chan struct{} { return s.ready }

func (s *Server) housekeep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.statusLimit.Reap(now)
			s.loginLimit.Reap(now)
			s.cache.Reap(now)

			// Offence counters decay. Without this an address that misbehaved
			// once hours ago stays one step from a block forever, and a
			// dynamic IP inherits somebody else's history.
			s.mu.Lock()
			for k := range s.offences {
				if s.offences[k] <= 1 {
					delete(s.offences, k)
				} else {
					s.offences[k]--
				}
			}
			s.mu.Unlock()
		}
	}
}

// RetuneLimits swaps the L7 rate budgets in place, so a posture change applies
// without restarting sentry — which would drop every live player. A zero rate
// disables that limiter.
func (s *Server) RetuneLimits(statusRate, statusBurst, loginRate, loginBurst float64) {
	s.statusLimit.SetRate(statusRate, statusBurst)
	s.loginLimit.SetRate(loginRate, loginBurst)
}

// WatchPosture polls the tuning file edged writes and retunes the L7 limiters
// when it changes. It mirrors the 30s cadence of the soft-block gate watcher —
// a posture change is an operator action, not a hot path, so polling is enough
// and keeps the fsnotify dependency out.
func (s *Server) WatchPosture(ctx context.Context, path string) {
	if path == "" {
		return
	}
	var last posture.Tuning
	var seen bool
	apply := func() {
		t, ok, err := posture.ReadTuning(path)
		if err != nil {
			s.log.Warn("posture tuning read failed", "path", path, "err", err)
			return
		}
		if !ok || (seen && t == last) {
			return
		}
		s.RetuneLimits(t.StatusRate, t.StatusBurst, t.LoginRate, t.LoginBurst)
		s.log.Info("posture applied", "level", t.Level,
			"statusRate", t.StatusRate, "loginRate", t.LoginRate)
		last, seen = t, true
	}
	apply() // apply immediately if a file already exists at startup
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			apply()
		}
	}
}

// handle processes one client connection.
func (s *Server) handle(conn net.Conn) {
	defer conn.Close()

	client, err := forward.AddrPort(conn.RemoteAddr())
	if err != nil {
		s.log.Debug("unusable client address", "err", err)
		return
	}
	ip := client.Addr().Unmap().String()

	if !s.acquire(ip) {
		s.Metrics.TooManyConns.Add(1)
		s.record(ip, VerdictTooManyConns, client)
		return
	}
	defer s.release(ip)

	// Slowloris control. A client that has not produced a handshake by now is
	// holding a socket for no legitimate reason.
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	hs, raw, leftover, err := readHandshake(conn)
	if err != nil {
		switch {
		case errors.Is(err, minecraft.ErrLegacyPing):
			// Not an attack, just an old client. Counted separately so it
			// does not pollute the malformed rate.
			s.Metrics.LegacyPing.Add(1)
			s.log.Debug("legacy ping", "client", ip)
		case isTimeout(err):
			s.Metrics.Timeouts.Add(1)
			s.record(ip, VerdictTimeout, client)
		case isDisconnect(err):
			// TCP health checks and port scanners connect and close; that is
			// not a protocol violation.
			s.log.Debug("closed before handshake", "client", ip, "err", err)
		default:
			s.Metrics.Malformed.Add(1)
			s.record(ip, VerdictMalformed, client)
			s.log.Debug("malformed handshake", "client", ip, "err", err)
		}
		return
	}

	host := hs.CleanAddress()
	route := s.routes.Load().lookup(host)
	if route == nil {
		// The hole this component exists to close: an unknown hostname is
		// rejected, never forwarded to whatever backend happens to be first.
		s.Metrics.UnknownHost.Add(1)
		s.record(ip, VerdictUnknownHost, client)
		s.log.Debug("unknown host", "client", ip, "host", host,
			"protocol", hs.ProtocolVersion)
		return
	}

	if hs.IsStatus() {
		s.handleStatus(conn, client, ip, host, route, hs, raw, leftover)
		return
	}
	s.handleLogin(conn, client, ip, host, route, raw, leftover)
}

// acquire reserves a concurrency slot for ip.
func (s *Server) acquire(ip string) bool {
	if s.cfg.MaxPerSource <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[ip] >= s.cfg.MaxPerSource {
		return false
	}
	s.perIP[ip]++
	return true
}

func (s *Server) release(ip string) {
	if s.cfg.MaxPerSource <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[ip] <= 1 {
		delete(s.perIP, ip)
	} else {
		s.perIP[ip]--
	}
}

// isBlockable reports whether a verdict counts towards an automatic block and
// is reported to CrowdSec. Only malformed protocol qualifies: no legitimate
// client produces it. Unknown hostnames (stale DNS, typos), rate and
// connection limits (shared NAT, enthusiastic clients) and timeouts (flaky
// links) all catch real players, and the limits have already done their job.
func isBlockable(v Verdict) bool {
	return v == VerdictMalformed
}

// blockPrefix is the unit offences are counted and blocked in. An IPv6 host
// usually controls a whole /64 and can rotate through it freely, so IPv6 is
// grouped by /64 unless that would cover a never-block address.
func (s *Server) blockPrefix(addr netip.Addr) netip.Prefix {
	host := netip.PrefixFrom(addr, addr.BitLen())
	if addr.Is4() {
		return host
	}
	net64 := netip.PrefixFrom(addr, 64).Masked()
	for _, p := range s.cfg.NeverBlock {
		if p.Overlaps(net64) {
			return host
		}
	}
	return net64
}

// exempt reports whether an address must never be blocked.
func (s *Server) exempt(addr netip.Addr) bool {
	for _, p := range s.cfg.NeverBlock {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// record notes a rejection and blocks the source once it has earned it.
//
// One bad connection is noise — a scanner, a misconfigured client, a player on
// a flaky link. A pattern is a decision, and once made it belongs in the
// kernel where it costs almost nothing to enforce.
func (s *Server) record(ip string, v Verdict, client netip.AddrPort) {
	addr := client.Addr().Unmap()
	exempt := s.exempt(addr)

	// Feed the event out for CrowdSec, independent of in-process blocking and
	// of the operational log level. Exempt sources are never reported, so a
	// management network cannot ban itself.
	if s.events != nil && !exempt && isBlockable(v) {
		s.events.Info("verdict", "client_ip", ip, "verdict", string(v))
	}

	if s.cfg.BlockAfter <= 0 || s.cfg.Blocklist == nil {
		return
	}
	if !isBlockable(v) {
		return
	}
	if exempt {
		s.log.Debug("source is exempt from blocking", "client", ip, "verdict", string(v))
		return
	}

	prefix := s.blockPrefix(addr)
	key := prefix.String()
	s.mu.Lock()
	s.offences[key]++
	n := s.offences[key]
	if n >= s.cfg.BlockAfter {
		delete(s.offences, key)
	}
	s.mu.Unlock()

	if n < s.cfg.BlockAfter {
		return
	}

	ttl := s.cfg.BlockFor
	if ttl <= 0 {
		ttl = time.Hour
	}
	// Reason 1 is REASON_BLOCKLIST in bpf/edge_filter.h.
	if err := s.cfg.Blocklist.Block(prefix, ttl, 1); err != nil {
		s.log.Warn("could not push to blocklist", "client", ip, "err", err)
		return
	}
	s.Metrics.Blocked.Add(1)
	s.log.Info("source blocked", "client", ip, "prefix", prefix, "verdict", string(v),
		"offences", n, "ttl", ttl)
}

// isDisconnect reports whether a read ended because the client went away,
// as opposed to sending something that does not parse.
func isDisconnect(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// router resolves hostnames to routes.
type router struct {
	exact    map[string]*Route
	wildcard []wildcardRoute
}

type wildcardRoute struct {
	suffix string // ".example.com"
	route  *Route
}

func newRouter(routes []Route) (*router, error) {
	r := &router{exact: make(map[string]*Route)}

	for i := range routes {
		rt := &routes[i]
		if rt.Backend == "" {
			return nil, fmt.Errorf("proxy: route %d has no backend", i)
		}
		if len(rt.Hosts) == 0 {
			return nil, fmt.Errorf("proxy: route %d has no hosts", i)
		}
		for _, h := range rt.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			switch {
			case h == "":
				return nil, fmt.Errorf("proxy: route %d has an empty host", i)
			case h == "*":
				// A catch-all would forward raw-IP connections to a
				// backend. Not expressible here, by design.
				return nil, fmt.Errorf(
					`proxy: route %d uses "*"; unmatched hostnames are rejected by design`, i)
			case strings.HasPrefix(h, "*."):
				suffix := h[1:] // ".example.com"
				if strings.Contains(suffix, "*") {
					return nil, fmt.Errorf("proxy: route %d: %q may only use a leading wildcard", i, h)
				}
				r.wildcard = append(r.wildcard, wildcardRoute{suffix: suffix, route: rt})
			default:
				if _, dup := r.exact[h]; dup {
					return nil, fmt.Errorf("proxy: host %q is claimed by more than one route", h)
				}
				r.exact[h] = rt
			}
		}
	}
	// Most specific wildcard first, so "*.lobby.example.com" wins over
	// "*.example.com" regardless of route order.
	sort.SliceStable(r.wildcard, func(i, j int) bool {
		return len(r.wildcard[i].suffix) > len(r.wildcard[j].suffix)
	})
	return r, nil
}

// lookup resolves host, preferring exact matches over wildcards so a specific
// route is never shadowed by a broader one.
func (r *router) lookup(host string) *Route {
	if host == "" {
		return nil
	}
	if rt, ok := r.exact[host]; ok {
		return rt
	}
	for _, w := range r.wildcard {
		if strings.HasSuffix(host, w.suffix) {
			return w.route
		}
	}
	return nil
}
