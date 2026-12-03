// Package threatfeed pulls IP reputation from external sources and enforces it
// in the kernel filter.
//
// Every source — a static list (FireHOL, Spamhaus, Tor), an API (AbuseIPDB), a
// local engine (CrowdSec), a GeoIP country set — is a Provider that yields a set
// of prefixes. A manager fetches them on a schedule, subtracts the operator's
// whitelist, and writes the union into the XDP blocklist with a TTL a little
// longer than the refresh interval. The TTL is the safety net: if the manager
// stops, the feed entries simply expire, so a stale or misbehaving feed can
// never wedge the blocklist permanently.
//
// The design mirrors the licence provider abstraction: the wiring never assumes
// a particular source, so adding one is adding a Provider, not touching the
// manager.
package threatfeed

import (
	"context"
	"net/netip"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// Category groups providers for the UI and lets the manager apply per-kind
// policy later (e.g. treat GeoIP more cautiously than a curated blocklist).
type Category string

const (
	CategoryBlocklist  Category = "blocklist"  // curated bad-IP lists
	CategoryReputation Category = "reputation" // scored reputation (AbuseIPDB)
	CategoryVPN        Category = "vpn"        // VPN/proxy/datacenter/Tor
	CategoryGeo        Category = "geo"        // country blocking
	CategoryEngine     Category = "engine"     // CrowdSec and similar
)

// Provider is one source of prefixes to block.
type Provider interface {
	// ID is the stable key used in config and status (e.g. "firehol-level1").
	ID() string
	// Name is the human label.
	Name() string
	// Category groups it in the UI.
	Category() Category
	// Fetch returns the prefixes this source currently wants blocked.
	Fetch(ctx context.Context) ([]netip.Prefix, error)
}

// Configurable is an optional interface a provider implements when it needs
// runtime settings — an API key, a local endpoint. The manager calls Configure
// before each Fetch, so a key changed in the dashboard takes effect on the next
// refresh without a restart.
type Configurable interface {
	Configure(cfg Config)
}

// Keyed is implemented by providers that require an API key, so the dashboard
// knows to show a key field and can flag a missing key.
type Keyed interface {
	NeedsKey() bool
}

// FetchResult is a provider's outcome for one refresh cycle, for status display.
type FetchResult struct {
	ProviderID string    `json:"providerId"`
	Name       string    `json:"name"`
	Category   Category  `json:"category"`
	Count      int       `json:"count"`
	At         time.Time `json:"at"`
	Err        string    `json:"error,omitempty"`
	NeedsKey   bool      `json:"needsKey,omitempty"`
}

// Blocklist is the enforcement sink — the XDP filter. *xdp.Loader satisfies it.
type Blocklist interface {
	Block(prefix netip.Prefix, ttl time.Duration, reason uint8) error
	Unblock(prefix netip.Prefix) error
	Blocklist() ([]xdp.BlockEntry, error)
}

// soft reports whether a category is enforced in edge-sentry (L7) rather than
// the kernel filter. VPN/proxy and GeoIP ranges can catch a legitimate player,
// so they are checked where the username is known and an allow list can override
// them. High-confidence categories drop in XDP, before a socket is spent.
func (c Category) soft() bool {
	return c == CategoryVPN || c == CategoryGeo
}
