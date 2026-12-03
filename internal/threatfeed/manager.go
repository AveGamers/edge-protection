package threatfeed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AveGamers/edge-protection/internal/netutil"
	"github.com/AveGamers/edge-protection/internal/protectiongate"
)

// reasonFeed is the XDP block reason for feed entries. It mirrors
// REASON_BLOCKLIST in bpf/edge_filter.h; kept local so this package does not
// import xdp.
const reasonFeed uint8 = 1

// DefaultRefresh is how often feeds are pulled when the config does not say.
const DefaultRefresh = 6 * time.Hour

// Status is the manager's current state, for the dashboard.
type Status struct {
	Enabled      bool          `json:"enabled"`
	LastRun      time.Time     `json:"lastRun,omitempty"`
	TotalBlocked int           `json:"totalBlocked"`
	Providers    []FetchResult `json:"providers"`
	// GateError is set while the edge-sentry gate could not be written; the
	// manager retries every minute until it succeeds.
	GateError string `json:"gateError,omitempty"`
}

// gateRetry is the retry interval after a failed gate write.
const gateRetry = time.Minute

// Manager fetches enabled feeds on a schedule and enforces them in the XDP
// blocklist. Entries are written with a TTL longer than the refresh interval, so
// a source that drops an address, or a manager that stops, lets the block expire
// on its own.
type Manager struct {
	blocklist Blocklist
	store     *Store
	gatePath  string                // where the soft-block gate is written for edge-sentry
	never     func() []netip.Prefix // ranges a feed may never block (private, loopback, node, admin sources), evaluated per refresh
	all       map[string]Provider   // every known provider, by ID
	order     []string              // display order
	log       *slog.Logger
	now       func() time.Time

	// refreshMu serialises refreshes: the ticker, Save and the API can all
	// trigger one, and providers and the gate file are not safe to share.
	refreshMu sync.Mutex
	// gateMu serialises the final config check plus gate publication in a
	// refresh with Save, so a disable can never be overwritten by a refresh.
	gateMu     sync.Mutex
	gateFailed atomic.Bool
	gateErr    atomic.Value  // string: last gate write error, "" once a write succeeds
	resched    chan struct{} // re-plans the timer (e.g. to the fast retry) without refreshing
	// failedGate is the payload of the last failed gate write, retried on its
	// own (no feed downloads) as long as the config it was built for is current.
	failedGate *gatePayload
	// wake restarts the schedule after a config change (see Save).
	wake chan struct{}
	// lastSoft keeps each soft provider's last successful result, so a failed
	// download keeps enforcing the previous ranges instead of clearing them.
	// Entries are bound to the provider settings they were fetched with and
	// persisted to cachePath, so they also survive an edged restart.
	lastSoft  map[string]softCache
	cachePath string

	mu     sync.Mutex
	status Status
}

// Shortest prefixes a feed may hard-block in XDP. A wider entry is treated as
// a broken or hostile feed line and dropped.
const (
	minFeedBitsV4 = 8
	minFeedBitsV6 = 16
)

type gatePayload struct {
	soft      []netip.Prefix
	usernames []string
	cfg       Config
}

// retryGate rewrites the last failed gate payload if its config is still
// current. It reports whether a payload was pending.
func (m *Manager) retryGate() bool {
	m.gateMu.Lock()
	defer m.gateMu.Unlock()
	p := m.failedGate
	if p == nil {
		return false
	}
	if !reflect.DeepEqual(m.store.Config(), p.cfg) {
		m.failedGate = nil // superseded; the regular refresh publishes the new one
		return false
	}
	if m.writeGate(p.soft, p.usernames) == nil {
		m.failedGate = nil
		st := m.Status()
		m.setStatus(st)
	}
	return true
}

type softCache struct {
	Fingerprint string         `json:"fingerprint"`
	Prefixes    []netip.Prefix `json:"prefixes"`
}

// WithCache persists soft-provider results to path.
func (m *Manager) WithCache(path string) *Manager {
	m.cachePath = path
	return m
}

// softFingerprint identifies the settings a soft result was fetched with
// (provider config and selected countries); secrets are hashed, not stored.
func softFingerprint(cfg Config, id string) string {
	// Only settings that change this provider's results count: the country
	// list matters for GeoIP alone.
	var countries []string
	if id == "geoip" {
		seen := map[string]bool{}
		for _, c := range cfg.GeoCountries {
			c = strings.ToUpper(strings.TrimSpace(c))
			if c != "" && !seen[c] {
				seen[c] = true
				countries = append(countries, c)
			}
		}
		sort.Strings(countries)
	}
	b, _ := json.Marshal(struct {
		Provider  ProviderConfig
		Countries []string
	}{cfg.Providers[id], countries})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// softCache returns the cache, loading it from disk on first use. Caller
// holds refreshMu.
func (m *Manager) softCache() map[string]softCache {
	if m.lastSoft == nil {
		m.lastSoft = map[string]softCache{}
		if m.cachePath != "" {
			if b, err := os.ReadFile(m.cachePath); err == nil {
				_ = json.Unmarshal(b, &m.lastSoft)
			}
		}
	}
	return m.lastSoft
}

func (m *Manager) saveSoftCache() {
	if m.cachePath == "" {
		return
	}
	b, err := json.Marshal(m.lastSoft)
	if err == nil {
		tmp := m.cachePath + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, m.cachePath)
		}
	}
	if err != nil {
		m.log.Warn("threatfeed: saving soft-block cache failed", "err", err)
	}
}

func normalizeAll(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if n, err := netutil.NormalizePrefix(p); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func tooWide(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < minFeedBitsV4
	}
	return p.Bits() < minFeedBitsV6
}

// NewManager builds a manager over the built-in providers plus any extras
// (e.g. an API-key provider constructed from config).
func NewManager(blocklist Blocklist, store *Store, log *slog.Logger, extra ...Provider) *Manager {
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{blocklist: blocklist, store: store, all: map[string]Provider{}, log: log, now: time.Now, wake: make(chan struct{}, 1), resched: make(chan struct{}, 1)}
	for _, p := range append(BuiltinProviders(), extra...) {
		if _, dup := m.all[p.ID()]; !dup {
			m.order = append(m.order, p.ID())
		}
		m.all[p.ID()] = p
	}
	return m
}

// WithGate sets the path of the soft-block gate written for edge-sentry. Without
// it, VPN/GeoIP categories fall back to XDP enforcement (no username override).
func (m *Manager) WithGate(path string) *Manager {
	m.gatePath = path
	return m
}

// WithNeverBlock marks ranges a feed must never block, no matter what a list
// says: loopback, the RFC1918/link-local private ranges, the node's own
// addresses and the configured admin sources. Without this a broad reputation
// or anti-VPN list that happens to cover the operator's own access path (e.g. a
// LAN or datacenter range) drops SSH, the dashboard and even ICMP — a total
// self-lockout. These are skipped on top of the user's WhitelistCIDR.
func (m *Manager) WithNeverBlock(never func() []netip.Prefix) *Manager {
	m.never = never
	return m
}

// Available lists every known provider (for the UI to offer toggles), whether
// enabled or not.
func (m *Manager) Available() []FetchResult {
	out := make([]FetchResult, 0, len(m.order))
	for _, id := range m.order {
		p := m.all[id]
		fr := FetchResult{ProviderID: id, Name: p.Name(), Category: p.Category()}
		if k, ok := p.(Keyed); ok {
			fr.NeedsKey = k.NeedsKey()
		}
		out = append(out, fr)
	}
	return out
}

// Start runs an initial refresh and then refreshes on the configured interval
// until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		m.Refresh(ctx)
		lastRefresh := time.Now()
		for {
			// Re-read every cycle: block TTLs derive from the current interval,
			// so the schedule must follow it too or entries expire between runs.
			// A pending gate retry fires sooner but never replaces the regular
			// refresh, which keeps the XDP feeds current.
			interval := time.Until(lastRefresh.Add(m.store.Config().refresh()))
			if m.gateFailed.Load() {
				interval = min(interval, gateRetry)
			}
			t := time.NewTimer(max(interval, 0))
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				if time.Since(lastRefresh) < m.store.Config().refresh() && m.retryGate() {
					continue
				}
				m.Refresh(ctx)
				lastRefresh = time.Now()
			case <-m.wake:
				t.Stop()
				m.Refresh(ctx)
				lastRefresh = time.Now()
			case <-m.resched:
				t.Stop() // loop: the next timer uses the fast retry interval
			}
		}
	}()
}

// Refresh pulls every enabled provider once and syncs the blocklist. Safe to
// call manually (the dashboard's "refresh now").
func (m *Manager) Refresh(ctx context.Context) Status {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	// Runs last, so blocks written under a config read before an allowlist
	// change are removed too.
	defer m.purgeAllowed()
	if ctx.Err() != nil {
		return m.Status() // waited out its deadline behind another refresh
	}
	cfg := m.store.Config()
	st := Status{Enabled: cfg.Enabled, LastRun: m.now()}
	if !cfg.Enabled {
		// Clear the soft gate so edge-sentry stops enforcing yesterday's ranges,
		// but keep the username allow list — an operator may run it without feeds.
		m.gateMu.Lock()
		if cur := m.store.Config(); !cur.Enabled {
			m.publishGate(nil, cur)
		}
		m.gateMu.Unlock()
		m.setStatus(st)
		return m.Status()
	}

	ttl := 2 * cfg.refresh()
	seen := map[netip.Prefix]bool{}   // hard (XDP) prefixes, for de-dup
	soft := map[netip.Prefix]string{} // soft (sentry) prefix -> provider ID
	for _, id := range m.order {
		pc := cfg.Providers[id]
		if !pc.Enabled {
			if _, ok := m.softCache()[id]; ok {
				delete(m.lastSoft, id) // a disabled provider's ranges are dropped for good
				m.saveSoftCache()
			}
			continue
		}
		p := m.all[id]
		if c, ok := p.(Configurable); ok {
			c.Configure(cfg)
		}
		res := FetchResult{ProviderID: id, Name: p.Name(), Category: p.Category(), At: m.now()}
		fp := softFingerprint(cfg, id)
		prefixes, err := p.Fetch(ctx)
		if err != nil {
			res.Err = err.Error()
			m.log.Warn("threatfeed: fetch failed", "provider", id, "err", err)
			st.Providers = append(st.Providers, res)
			cached, ok := m.softCache()[id]
			if !p.Category().soft() || !ok || cached.Fingerprint != fp {
				continue
			}
			prefixes = cached.Prefixes // keep enforcing the last good result
		} else if p.Category().soft() {
			m.softCache()[id] = softCache{Fingerprint: fp, Prefixes: prefixes}
			m.saveSoftCache()
		}
		// Read after the fetch, which can take minutes: protection must reflect
		// the configuration at the moment the blocks are written.
		cur := m.store.Config()
		if !cur.Enabled || !cur.Providers[id].Enabled {
			continue // disabled while fetching
		}
		whitelist := normalizeAll(cur.WhitelistCIDR)
		var protected []netip.Prefix
		if m.never != nil {
			protected = m.never()
		}
		never := normalizeAll(protected)
		isSoft := p.Category().soft()
		n := 0
		for _, raw := range prefixes {
			pr, err := netutil.NormalizePrefix(raw)
			if err != nil {
				continue
			}
			if whitelisted(pr, whitelist) || whitelisted(pr, never) {
				continue
			}
			if isSoft {
				if _, dup := soft[pr]; dup {
					continue
				}
				soft[pr] = id
				n++
				continue
			}
			if seen[pr] || tooWide(pr) {
				continue
			}
			seen[pr] = true
			if err := m.blocklist.Block(pr, ttl, reasonFeed); err == nil {
				n++
			}
		}
		res.Count = n
		st.Providers = append(st.Providers, res)
		if !isSoft {
			// An allowlist saved while this batch was written may have been
			// purged before the batch reached it.
			m.purgeAllowed()
		}
	}

	// Hand the soft ranges (VPN/GeoIP) and the username allow list to
	// edge-sentry, judged against the config as it is now: a provider disabled
	// or a range whitelisted during the refresh must not be published.
	if ctx.Err() != nil {
		// Fetches were cut short; publishing would replace a healthy gate with
		// an incomplete one.
		m.setStatus(st)
		return m.Status()
	}
	m.gateMu.Lock()
	defer m.gateMu.Unlock()
	final := m.store.Config()
	if !reflect.DeepEqual(final, cfg) {
		// Settings changed while fetching (a country removed, a provider
		// toggled). Results fetched under the old settings are not published;
		// the save queued a fresh refresh that will.
		m.log.Info("threatfeed: config changed during refresh; gate left to the next run")
		m.setStatus(st)
		return m.Status()
	}
	finalWL := normalizeAll(final.WhitelistCIDR)
	softList := make([]netip.Prefix, 0, len(soft))
	for pr, provider := range soft {
		if final.Enabled && final.Providers[provider].Enabled && !whitelisted(pr, finalWL) {
			softList = append(softList, pr)
		}
	}
	m.publishGate(softList, final)

	st.TotalBlocked = len(seen) + len(soft)
	m.setStatus(st)
	m.log.Info("threatfeed refreshed", "xdpBlocked", len(seen), "softBlocked", len(soft),
		"providers", len(st.Providers))
	return m.Status()
}

// writeGate publishes the soft-block set and username allow list for edge-sentry.
// A no-op when no gate path is configured.
// publishGate writes the gate for cfg and remembers the payload if the write
// fails, so it can be retried without new downloads. Caller holds gateMu.
func (m *Manager) publishGate(soft []netip.Prefix, cfg Config) {
	if m.writeGate(soft, cfg.WhitelistUsernames) != nil {
		m.failedGate = &gatePayload{soft: soft, usernames: cfg.WhitelistUsernames, cfg: cfg}
	} else {
		m.failedGate = nil
	}
}

func (m *Manager) writeGate(soft []netip.Prefix, usernames []string) error {
	if m.gatePath == "" {
		return nil
	}
	if err := protectiongate.Write(m.gatePath, soft, usernames); err != nil {
		m.log.Warn("threatfeed: writing protection gate failed", "path", m.gatePath, "err", err)
		m.gateFailed.Store(true)
		m.gateErr.Store(err.Error())
		select {
		case m.resched <- struct{}{}:
		default:
		}
		return err
	}
	m.gateFailed.Store(false)
	m.gateErr.Store("")
	return nil
}

// RedactedConfig returns the stored config without secrets, for the API.
func (m *Manager) RedactedConfig() Config { return m.store.Redacted() }

// Save stores a new config and refreshes in the background so the change takes
// effect without blocking the request on a round of feed downloads.
func (m *Manager) Save(c Config) error {
	m.gateMu.Lock()
	if err := m.store.Save(c); err != nil {
		m.gateMu.Unlock()
		return err
	}
	// Turning protection off must restore player access at once, not after an
	// in-flight download; that refresh sees the changed config and does not
	// publish.
	var gerr error
	if !c.Enabled {
		m.publishGate(nil, m.store.Config())
		if m.failedGate != nil {
			gerr = errors.New(m.gateErr.Load().(string))
		}
	}
	m.gateMu.Unlock()
	m.purgeAllowed()
	// The config is committed either way: always reconcile, which also
	// retries a failed clear right away.
	m.queueRefresh()
	if gerr != nil {
		return fmt.Errorf("protection disabled, but clearing the edge-sentry gate failed (retrying): %w", gerr)
	}
	return nil
}

// queueRefresh refreshes now and restarts the schedule from the current
// interval.
func (m *Manager) queueRefresh() {
	select {
	case m.wake <- struct{}{}:
	default: // a refresh is already queued
	}
}

func (m *Manager) setStatus(s Status) {
	// The gate error reflects the last write attempt, not this run: a run that
	// did not write (cancelled, superseded) must not hide a pending failure.
	if e, _ := m.gateErr.Load().(string); e != "" {
		s.GateError = e
	} else {
		s.GateError = ""
	}
	m.mu.Lock()
	m.status = s
	m.mu.Unlock()
}

// Status returns the last refresh outcome.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// whitelisted reports whether a feed prefix should be skipped because it
// overlaps the operator's whitelist. Conservative on purpose: a feed range that
// contains even one whitelisted address is skipped entirely, since the XDP
// blocklist has no allow-override — better to under-block than to block a
// whitelisted player.
// purgeAllowed removes every XDP block that overlaps the allowlist or a
// never-block range, whatever wrote it and whether feeds are enabled or not.
func (m *Manager) purgeAllowed() {
	allowed := normalizeAll(m.store.Config().WhitelistCIDR)
	if m.never != nil {
		allowed = append(allowed, normalizeAll(m.never())...)
	}
	if len(allowed) == 0 {
		return
	}
	entries, err := m.blocklist.Blocklist()
	if err != nil {
		m.log.Warn("threatfeed: listing blocks for allowlist cleanup failed", "err", err)
		return
	}
	n := 0
	for _, e := range entries {
		if !whitelisted(e.Prefix, allowed) {
			continue
		}
		if err := m.blocklist.Unblock(e.Prefix); err != nil {
			m.log.Warn("threatfeed: removing allowlisted block failed", "prefix", e.Prefix, "err", err)
			continue
		}
		n++
	}
	if n > 0 {
		m.log.Info("threatfeed: removed blocks covering allowlisted addresses", "count", n)
	}
}

func whitelisted(p netip.Prefix, wl []netip.Prefix) bool {
	for _, w := range wl {
		if w.Overlaps(p) {
			return true
		}
	}
	return false
}
