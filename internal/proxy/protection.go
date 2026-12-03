package proxy

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AveGamers/edge-protection/internal/protectiongate"
)

// Protection is the L7 soft-block check consulted at login: it decides whether
// a source address is on a VPN/proxy/GeoIP list, and whether a username is on
// the operator's allow list. A whitelisted username overrides a soft-blocked
// address — the whole reason this runs here rather than in XDP. Optional; when
// the Config field is nil no soft-block check happens.
type Protection interface {
	// SoftBlocked reports whether addr is on a soft-block list.
	SoftBlocked(addr netip.Addr) bool
	// AllowedUser reports whether name is on the username allow list. Compared
	// case-insensitively.
	AllowedUser(name string) bool
}

// prefixSet is a longest-prefix-match set tuned for the edge's access pattern:
// rebuilt rarely (a feed refresh, minutes to hours apart) and queried once per
// login. Prefixes are bucketed by bit length; a lookup masks the query address
// to each length that has entries and probes a map. That is one map lookup per
// distinct prefix length — a couple dozen at most — no matter whether the set
// holds a hundred ranges or several million.
type prefixSet struct {
	v4     map[int]map[[4]byte]struct{}
	v6     map[int]map[[16]byte]struct{}
	v4lens []int
	v6lens []int
}

func newPrefixSet(prefixes []netip.Prefix) *prefixSet {
	s := &prefixSet{v4: map[int]map[[4]byte]struct{}{}, v6: map[int]map[[16]byte]struct{}{}}
	for _, p := range prefixes {
		p = p.Masked()
		bits := p.Bits()
		if p.Addr().Is4() {
			m := s.v4[bits]
			if m == nil {
				m = map[[4]byte]struct{}{}
				s.v4[bits] = m
			}
			m[p.Addr().As4()] = struct{}{}
		} else {
			m := s.v6[bits]
			if m == nil {
				m = map[[16]byte]struct{}{}
				s.v6[bits] = m
			}
			m[p.Addr().As16()] = struct{}{}
		}
	}
	for l := range s.v4 {
		s.v4lens = append(s.v4lens, l)
	}
	for l := range s.v6 {
		s.v6lens = append(s.v6lens, l)
	}
	return s
}

// Contains reports whether addr falls inside any prefix in the set.
func (s *prefixSet) Contains(addr netip.Addr) bool {
	if s == nil {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		for _, bits := range s.v4lens {
			p, err := addr.Prefix(bits)
			if err != nil {
				continue
			}
			if _, ok := s.v4[bits][p.Addr().As4()]; ok {
				return true
			}
		}
		return false
	}
	for _, bits := range s.v6lens {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if _, ok := s.v6[bits][p.Addr().As16()]; ok {
			return true
		}
	}
	return false
}

// GateProtection implements Protection from a protectiongate file that edged
// writes. It reloads on mtime change so a feed refresh in edged takes effect in
// edge-sentry without a restart, and holds the parsed set behind an RWMutex so
// the login path reads it lock-light.
type GateProtection struct {
	path string
	log  *slog.Logger

	mu      sync.RWMutex
	set     *prefixSet
	users   map[string]struct{}
	modTime time.Time
}

// NewGateProtection builds a gate reader and loads it once so the first login
// is already protected. A load error is logged, not fatal — a broken gate must
// not take the proxy down.
func NewGateProtection(path string, log *slog.Logger) *GateProtection {
	if log == nil {
		log = slog.Default()
	}
	g := &GateProtection{path: path, log: log, set: newPrefixSet(nil), users: map[string]struct{}{}}
	g.reload()
	return g
}

// Watch reloads the gate on a ticker until ctx is cancelled. Cheap: it stats
// the file and only re-parses when the mtime moved.
func (g *GateProtection) Watch(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.reload()
		}
	}
}

func (g *GateProtection) reload() {
	fi, err := os.Stat(g.path)
	if err != nil {
		if !os.IsNotExist(err) {
			g.log.Warn("protection gate stat failed", "path", g.path, "err", err)
		}
		return
	}
	g.mu.RLock()
	unchanged := fi.ModTime().Equal(g.modTime)
	g.mu.RUnlock()
	if unchanged {
		return
	}

	f, err := protectiongate.Read(g.path)
	if err != nil {
		g.log.Warn("protection gate read failed", "path", g.path, "err", err)
		return
	}
	set := newPrefixSet(f.Prefixes())
	users := make(map[string]struct{}, len(f.Usernames))
	for _, u := range f.Usernames {
		users[strings.ToLower(strings.TrimSpace(u))] = struct{}{}
	}

	g.mu.Lock()
	g.set = set
	g.users = users
	g.modTime = fi.ModTime()
	g.mu.Unlock()
	g.log.Info("protection gate loaded", "softRanges", len(f.SoftCIDR), "allowedUsers", len(users))
}

// SoftBlocked implements Protection.
func (g *GateProtection) SoftBlocked(addr netip.Addr) bool {
	g.mu.RLock()
	set := g.set
	g.mu.RUnlock()
	return set.Contains(addr)
}

// AllowedUser implements Protection.
func (g *GateProtection) AllowedUser(name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	g.mu.RLock()
	_, ok := g.users[key]
	g.mu.RUnlock()
	return ok
}
