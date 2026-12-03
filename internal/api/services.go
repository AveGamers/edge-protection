package api

import (
	"net/netip"
	"time"

	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/wg"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

// The subsystems the API reaches into, each a narrow interface. Narrow because
// the API only needs a slice of what each package can do, and because a small
// interface is a small thing to fake in a test.

// XDPService is the kernel filter, as the API uses it.
type XDPService interface {
	Stats() (xdp.Stats, error)
	Config() (xdp.Config, error)
	UpdateConfig(func(*xdp.Config)) error
	Blocklist() ([]xdp.BlockEntry, error)
	Block(prefix netip.Prefix, ttl time.Duration, reason uint8) error
	Unblock(prefix netip.Prefix) error
	Contains(addr netip.Addr) (bool, error)
	Ports() ([]xdp.PortPolicy, error)
}

// WGService is the WireGuard manager. Reads live status, and edits the
// wg-quick .conf files the tunnel-management UI treats as the source of truth.
type WGService interface {
	Devices() ([]wg.Device, error)
	ListConfigs() ([]string, error)
	ReadConfig(name string) (string, error)
	WriteConfig(name, text string) error
	NewConfig(name, text string) (publicKey string, err error)
	DeleteConfig(name string) error
}

// RegistryService exposes the node configuration and what it renders.
type RegistryService interface {
	Node() registry.Node
	UpdateIf(change func(cur registry.Node) (registry.Node, error)) (registry.Node, error)
	History() []registry.Snapshot
	RollbackIf(id string, allow func(cur, target registry.Node) error) error
}

// MetricsQuerier answers range queries for the dashboard graphs. Backed by a
// Prometheus range query; kept as an interface so the API can be tested with a
// synthetic series.
type MetricsQuerier interface {
	// Range returns a named series over the last window, already reduced to
	// (timestamp, value) points. The name is one of a fixed allow-list, not
	// raw PromQL, so an API caller cannot run arbitrary queries.
	Range(series string, window, step time.Duration) ([]Sample, error)
}

// Sample is one point in a time series.
type Sample struct {
	T float64 `json:"t"` // unix seconds
	V float64 `json:"v"`
}

// AlertsConfig reads and writes the alerting notification settings (the Discord
// webhook), and reloads the alert manager so a change takes effect at once.
type AlertsConfig interface {
	// WebhookConfigured reports whether a webhook is set, without returning the
	// URL itself — a secret must not travel back to the browser.
	WebhookConfigured() (bool, error)
	// SetWebhook stores the URL and reloads the alert manager. An empty URL
	// clears it.
	SetWebhook(url string) error
}

// PlayerCounter reports how many players are online across the Java services,
// by status-pinging the backend. Optional; nil means the dashboard omits it.
type PlayerCounter interface {
	Players() (PlayerCount, error)
}

// PlayerCount is the aggregate online/max plus a per-service breakdown.
type PlayerCount struct {
	Online   int              `json:"online"`
	Max      int              `json:"max"`
	Services []ServicePlayers `json:"services"`
}

// ServicePlayers is one service's player figures.
type ServicePlayers struct {
	Name      string `json:"name"`
	Online    int    `json:"online"`
	Max       int    `json:"max"`
	Reachable bool   `json:"reachable"`
}
