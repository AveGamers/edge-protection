package threatfeed

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/protectiongate"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

func TestParsePrefixListFormats(t *testing.T) {
	in := `# a comment
1.2.3.0/24
5.6.7.8
9.10.11.0/24 ; SBL12345 trailing comment
; semicolon comment

  2001:db8::/32
garbage-line
`
	got, err := parsePrefixList(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.2.3.0/24", "5.6.7.8/32", "9.10.11.0/24", "2001:db8::/32"}
	if len(got) != len(want) {
		t.Fatalf("got %d prefixes, want %d: %v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].String() != w {
			t.Errorf("prefix %d = %s, want %s", i, got[i], w)
		}
	}
}

// fakeProvider yields fixed prefixes.
type fakeProvider struct {
	id       string
	cat      Category
	prefixes []netip.Prefix
	err      error
}

func (f *fakeProvider) ID() string         { return f.id }
func (f *fakeProvider) Name() string       { return f.id }
func (f *fakeProvider) Category() Category { return f.cat }
func (f *fakeProvider) Fetch(context.Context) ([]netip.Prefix, error) {
	return f.prefixes, f.err
}

// fakeBlock records what was blocked.
type fakeBlock struct {
	mu      sync.Mutex
	blocked map[string]time.Duration
}

func newFakeBlock() *fakeBlock { return &fakeBlock{blocked: map[string]time.Duration{}} }
func (f *fakeBlock) Block(p netip.Prefix, ttl time.Duration, _ uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blocked[p.String()] = ttl
	return nil
}
func (f *fakeBlock) Unblock(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.blocked, p.String())
	return nil
}

func (f *fakeBlock) Blocklist() ([]xdp.BlockEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []xdp.BlockEntry
	for p := range f.blocked {
		out = append(out, xdp.BlockEntry{Prefix: netip.MustParsePrefix(p)})
	}
	return out, nil
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestAllowlistRemovesCoveringBlocks(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	bl := newFakeBlock()
	bl.blocked["198.51.100.0/24"] = time.Hour // covers an address allowlisted below
	bl.blocked["203.0.113.9/32"] = 0          // a protected address
	bl.blocked["192.0.2.0/24"] = time.Hour    // unrelated, stays
	m := NewManager(bl, store, slog.New(slog.DiscardHandler)).
		WithNeverBlock(func() []netip.Prefix { return []netip.Prefix{pfx("203.0.113.0/28")} })

	// Feeds stay disabled: the cleanup must not depend on them.
	if err := m.Save(Config{WhitelistCIDR: []netip.Prefix{pfx("198.51.100.7/32")}}); err != nil {
		t.Fatal(err)
	}
	bl.mu.Lock()
	defer bl.mu.Unlock()
	if len(bl.blocked) != 1 || bl.blocked["192.0.2.0/24"] == 0 {
		t.Errorf("blocks after allowlist change: %v", bl.blocked)
	}
}

func TestRefreshBlocksAndRespectsWhitelist(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{
		Enabled: true,
		Providers: map[string]ProviderConfig{
			"feed-a": {Enabled: true},
			"feed-b": {Enabled: false}, // disabled → ignored
		},
		WhitelistCIDR: []netip.Prefix{pfx("10.0.0.0/8")},
	})

	fb := newFakeBlock()
	a := &fakeProvider{id: "feed-a", cat: CategoryBlocklist, prefixes: []netip.Prefix{
		pfx("1.2.3.4/32"), pfx("10.9.9.9/32"), // second is whitelisted
	}}
	b := &fakeProvider{id: "feed-b", cat: CategoryBlocklist, prefixes: []netip.Prefix{pfx("8.8.8.8/32")}}
	m := NewManager(fb, store, nil, a, b)

	st := m.Refresh(context.Background())
	if !fb.blockedHas("1.2.3.4/32") {
		t.Fatal("feed-a entry should be blocked")
	}
	if fb.blockedHas("10.9.9.9/32") {
		t.Fatal("whitelisted prefix must not be blocked")
	}
	if fb.blockedHas("8.8.8.8/32") {
		t.Fatal("disabled provider's entries must not be blocked")
	}
	if st.TotalBlocked != 1 {
		t.Fatalf("expected 1 blocked, got %d", st.TotalBlocked)
	}
	// TTL is longer than the refresh interval.
	if fb.blocked["1.2.3.4/32"] <= DefaultRefresh {
		t.Fatal("block TTL should exceed the refresh interval")
	}
}

func TestDisabledManagerBlocksNothing(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: false, Providers: map[string]ProviderConfig{"feed-a": {Enabled: true}}})
	fb := newFakeBlock()
	a := &fakeProvider{id: "feed-a", prefixes: []netip.Prefix{pfx("1.2.3.4/32")}}
	m := NewManager(fb, store, nil, a)
	m.Refresh(context.Background())
	if len(fb.blocked) != 0 {
		t.Fatal("a disabled manager must block nothing")
	}
}

func (f *fakeBlock) blockedHas(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.blocked[s]
	return ok
}

// TestSoftCategoriesGoToGateNotXDP verifies the split: VPN/GeoIP ranges are
// written to the soft-block gate for edge-sentry, never pushed to the XDP
// blocklist — otherwise a whitelisted username could never override them.
func TestSoftCategoriesGoToGateNotXDP(t *testing.T) {
	dir := t.TempDir()
	gatePath := filepath.Join(dir, "protection-gate.json")
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{
		Enabled: true,
		Providers: map[string]ProviderConfig{
			"hard": {Enabled: true},
			"vpn":  {Enabled: true},
		},
		WhitelistUsernames: []string{"Notch"},
	})

	fb := newFakeBlock()
	hard := &fakeProvider{id: "hard", cat: CategoryBlocklist, prefixes: []netip.Prefix{pfx("1.2.3.4/32")}}
	vpn := &fakeProvider{id: "vpn", cat: CategoryVPN, prefixes: []netip.Prefix{pfx("203.0.113.0/24")}}
	m := NewManager(fb, store, nil, hard, vpn).WithGate(gatePath)

	m.Refresh(context.Background())

	// Hard category → XDP.
	if !fb.blockedHas("1.2.3.4/32") {
		t.Error("blocklist category should reach the XDP blocklist")
	}
	// Soft category → NOT XDP.
	if fb.blockedHas("203.0.113.0/24") {
		t.Error("VPN category must not reach the XDP blocklist")
	}
	// Soft category + usernames → gate file.
	f, err := protectiongate.Read(gatePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.SoftCIDR) != 1 || f.SoftCIDR[0] != "203.0.113.0/24" {
		t.Errorf("gate softCIDR = %v, want [203.0.113.0/24]", f.SoftCIDR)
	}
	if len(f.Usernames) != 1 || f.Usernames[0] != "Notch" {
		t.Errorf("gate usernames = %v, want [Notch]", f.Usernames)
	}
}

func TestRefreshDropsOverlyWidePrefixes(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"feed": {Enabled: true}}})
	fb := newFakeBlock()
	p := &fakeProvider{id: "feed", cat: CategoryBlocklist, prefixes: []netip.Prefix{
		pfx("0.0.0.0/0"), pfx("64.0.0.0/2"), pfx("2000::/3"), pfx("203.0.113.0/24"),
	}}
	NewManager(fb, store, nil, p).Refresh(context.Background())
	for _, wide := range []string{"0.0.0.0/0", "64.0.0.0/2", "2000::/3"} {
		if fb.blockedHas(wide) {
			t.Errorf("%s must never be hard-blocked from a feed", wide)
		}
	}
	if !fb.blockedHas("203.0.113.0/24") {
		t.Error("a normal feed prefix must still be blocked")
	}
}

func TestRefreshNormalisesMappedPrefixes(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{
		Enabled:       true,
		Providers:     map[string]ProviderConfig{"feed": {Enabled: true}},
		WhitelistCIDR: []netip.Prefix{pfx("198.51.100.0/24")},
	})
	fb := newFakeBlock()
	p := &fakeProvider{id: "feed", cat: CategoryBlocklist, prefixes: []netip.Prefix{
		pfx("::ffff:0.0.0.0/96"),       // an IPv4 /0 in disguise
		pfx("::ffff:198.51.100.1/128"), // whitelisted once unmapped
		pfx("::ffff:203.0.113.5/128"),
	}}
	NewManager(fb, store, nil, p).Refresh(context.Background())
	if fb.blockedHas("0.0.0.0/0") || fb.blockedHas("::ffff:0.0.0.0/96") {
		t.Error("a mapped default route must never be hard-blocked")
	}
	if fb.blockedHas("198.51.100.1/32") || fb.blockedHas("::ffff:198.51.100.1/128") {
		t.Error("a mapped whitelisted address must not be blocked")
	}
	if !fb.blockedHas("203.0.113.5/32") {
		t.Error("a mapped address must be blocked as IPv4")
	}
}

type slowProvider struct {
	fakeProvider
	during func()
}

func (p *slowProvider) Fetch(ctx context.Context) ([]netip.Prefix, error) {
	p.during()
	return p.fakeProvider.Fetch(ctx)
}

func TestProviderDisabledDuringFetchBlocksNothing(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"feed": {Enabled: true}}})
	fb := newFakeBlock()
	p := &slowProvider{
		fakeProvider: fakeProvider{id: "feed", cat: CategoryBlocklist, prefixes: []netip.Prefix{pfx("203.0.113.0/24")}},
		during: func() {
			_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"feed": {Enabled: false}}})
		},
	}
	NewManager(fb, store, nil, p).Refresh(context.Background())
	if fb.blockedHas("203.0.113.0/24") {
		t.Fatal("a provider disabled while fetching must not publish its blocks")
	}
}

func TestCancelledRefreshKeepsGate(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"vpn": {Enabled: true}}})
	gate := filepath.Join(dir, "gate.json")
	p := &fakeProvider{id: "vpn", cat: CategoryVPN, prefixes: []netip.Prefix{pfx("203.0.113.0/24")}}
	m := NewManager(newFakeBlock(), store, nil, p).WithGate(gate)
	m.Refresh(context.Background())
	before, err := os.ReadFile(gate)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Refresh(ctx)
	after, _ := os.ReadFile(gate)
	if string(before) != string(after) {
		t.Fatal("a cancelled refresh must not replace the gate")
	}
}

func TestFailedSoftFetchKeepsPreviousRanges(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"vpn": {Enabled: true}}})
	gate := filepath.Join(dir, "gate.json")
	p := &fakeProvider{id: "vpn", cat: CategoryVPN, prefixes: []netip.Prefix{pfx("203.0.113.0/24")}}
	m := NewManager(newFakeBlock(), store, nil, p).WithGate(gate)
	m.Refresh(context.Background())
	p.err = errors.New("connection reset")
	m.Refresh(context.Background())
	after, _ := os.ReadFile(gate)
	if !strings.Contains(string(after), "203.0.113.0/24") {
		t.Fatalf("a failed download must keep the previous soft ranges, got %s", after)
	}
}

func TestSoftCacheSurvivesRestartAndFollowsSettings(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"vpn": {Enabled: true}}})
	gate, cache := filepath.Join(dir, "gate.json"), filepath.Join(dir, "cache.json")
	p := &fakeProvider{id: "vpn", cat: CategoryVPN, prefixes: []netip.Prefix{pfx("203.0.113.0/24")}}
	NewManager(newFakeBlock(), store, nil, p).WithGate(gate).WithCache(cache).Refresh(context.Background())

	p.err = errors.New("outage")
	NewManager(newFakeBlock(), store, nil, p).WithGate(gate).WithCache(cache).Refresh(context.Background()) // restarted edged
	if b, _ := os.ReadFile(gate); !strings.Contains(string(b), "203.0.113.0/24") {
		t.Fatalf("a restart during an outage must keep the cached ranges, got %s", b)
	}

	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"vpn": {Enabled: true, APIKey: "new-key"}}})
	NewManager(newFakeBlock(), store, nil, p).WithGate(gate).WithCache(cache).Refresh(context.Background())
	if b, _ := os.ReadFile(gate); strings.Contains(string(b), "203.0.113.0/24") {
		t.Fatal("cached ranges fetched under other settings must not be republished")
	}
}

func TestCountryChangeOnlyAffectsGeoIPFingerprint(t *testing.T) {
	a := Config{Providers: map[string]ProviderConfig{"vpn": {Enabled: true}, "geoip": {Enabled: true}}, GeoCountries: []string{"AU"}}
	b := a
	b.GeoCountries = []string{"RU"}
	if softFingerprint(a, "vpn") != softFingerprint(b, "vpn") {
		t.Error("the country list must not invalidate a VPN feed's cache")
	}
	if softFingerprint(a, "geoip") == softFingerprint(b, "geoip") {
		t.Error("the country list must invalidate the GeoIP cache")
	}
}

func TestDisablingProtectionClearsGateImmediately(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: true, Providers: map[string]ProviderConfig{"vpn": {Enabled: true}}})
	gate := filepath.Join(dir, "gate.json")
	p := &fakeProvider{id: "vpn", cat: CategoryVPN, prefixes: []netip.Prefix{pfx("203.0.113.0/24")}}
	m := NewManager(newFakeBlock(), store, nil, p).WithGate(gate)
	m.Refresh(context.Background())
	if err := m.Save(Config{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(gate); strings.Contains(string(b), "203.0.113.0/24") {
		t.Fatal("disabling protection must clear the soft gate without waiting for a refresh")
	}
}

func TestFailedGateWriteIsReportedAndRetried(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: false})
	blocker := filepath.Join(dir, "not-a-dir")
	_ = os.WriteFile(blocker, nil, 0o600)
	m := NewManager(newFakeBlock(), store, nil).WithGate(filepath.Join(blocker, "gate.json"))
	st := m.Refresh(context.Background())
	if st.GateError == "" {
		t.Fatal("a failed gate write must be visible in the status")
	}
	if !m.gateFailed.Load() {
		t.Fatal("a failed gate write must switch the schedule to fast retries")
	}
}

func TestGateRetryNeedsNoDownloads(t *testing.T) {
	dir := t.TempDir()
	store, _ := LoadStore(filepath.Join(dir, "tf.json"))
	_ = store.Save(Config{Enabled: false})
	gateDir := filepath.Join(dir, "gate")
	_ = os.WriteFile(gateDir, nil, 0o600) // a file where the directory should be: writes fail
	m := NewManager(newFakeBlock(), store, nil).WithGate(filepath.Join(gateDir, "gate.json"))
	m.Refresh(context.Background())
	if !m.gateFailed.Load() {
		t.Fatal("the first write must fail")
	}
	_ = os.Remove(gateDir)
	_ = os.Mkdir(gateDir, 0o700)
	if !m.retryGate() {
		t.Fatal("a failed payload must be pending for retry")
	}
	if m.gateFailed.Load() || m.Status().GateError != "" {
		t.Fatal("a successful retry must clear the failure")
	}
}
