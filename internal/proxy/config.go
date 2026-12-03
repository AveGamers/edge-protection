package proxy

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"time"

	"gopkg.in/yaml.v3"
)

// FileConfig is the on-disk configuration of edge-sentry.
//
// Separate from Config because the wire format has to stay stable for
// operators while the internal struct is free to change. edged generates this
// file from the service registry.
type FileConfig struct {
	Listen string `yaml:"listen"`

	Routes []FileRoute `yaml:"routes"`

	Timeouts struct {
		Handshake time.Duration `yaml:"handshake"`
		Backend   time.Duration `yaml:"backend"`
		Session   time.Duration `yaml:"session"`
	} `yaml:"timeouts"`

	Limits struct {
		StatusRate   float64 `yaml:"statusRate"`
		StatusBurst  float64 `yaml:"statusBurst"`
		LoginRate    float64 `yaml:"loginRate"`
		LoginBurst   float64 `yaml:"loginBurst"`
		MaxPerSource int64   `yaml:"maxPerSource"`
	} `yaml:"limits"`

	StatusCache struct {
		TTL      time.Duration `yaml:"ttl"`
		StaleFor time.Duration `yaml:"staleFor"`
	} `yaml:"statusCache"`

	Blocking struct {
		Enabled bool          `yaml:"enabled"`
		After   int           `yaml:"after"`
		For     time.Duration `yaml:"for"`
		PinPath string        `yaml:"pinPath"`

		// NeverBlock are prefixes that must never be blocked. The blocklist
		// drops a source on every port, SSH included, so management networks
		// belong here.
		NeverBlock []string `yaml:"neverBlock"`
	} `yaml:"blocking"`

	// Metrics is the address the Prometheus /metrics endpoint binds to. Empty
	// disables it. Bind somewhere private — loopback or the management tunnel —
	// never the public internet: the counters tell an attacker whether their
	// flood is working.
	Metrics string `yaml:"metrics"`

	LogLevel string `yaml:"logLevel"`
}

// FileRoute is one route as written in the configuration file.
type FileRoute struct {
	Hosts          []string `yaml:"hosts"`
	Backend        string   `yaml:"backend"`
	ProxyProtocol  bool     `yaml:"proxyProtocol"`
	OfflineMessage string   `yaml:"offlineMessage,omitempty"`
}

// LoadFile reads and validates a configuration file.
func LoadFile(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("proxy: reading %s: %w", path, err)
	}
	return ParseFile(data, path)
}

// RoutesOnlyDiffer reports whether two configurations differ in nothing but
// their routes, which a running edge-sentry applies on SIGHUP.
func RoutesOnlyDiffer(a, b FileConfig) bool {
	a.Routes, b.Routes = nil, nil
	return reflect.DeepEqual(a, b)
}

// ParseFile parses and validates configuration data; path is used in errors.
func ParseFile(data []byte, path string) (*FileConfig, error) {
	var fc FileConfig
	// KnownFields makes a typo in a key an error rather than a silently
	// ignored setting. A limit that was never applied because of a misspelled
	// field is the kind of thing nobody notices until an attack.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil {
		return nil, fmt.Errorf("proxy: parsing %s: %w", path, err)
	}

	if fc.Listen == "" {
		return nil, fmt.Errorf("proxy: %s: listen is required", path)
	}
	// Parsed here rather than at use time: a typo in a management prefix must
	// surface during --check, not on the day it would have saved somebody.
	for _, s := range fc.Blocking.NeverBlock {
		if _, err := parsePrefix(s); err != nil {
			return nil, fmt.Errorf("proxy: %s: blocking.neverBlock: %w", path, err)
		}
	}
	return &fc, nil
}

// ToConfig converts the file form into a runtime Config.
func (fc *FileConfig) ToConfig() Config {
	cfg := Config{
		Listen:           fc.Listen,
		HandshakeTimeout: fc.Timeouts.Handshake,
		BackendTimeout:   fc.Timeouts.Backend,
		MaxConnDuration:  fc.Timeouts.Session,
		StatusRate:       fc.Limits.StatusRate,
		StatusBurst:      fc.Limits.StatusBurst,
		LoginRate:        fc.Limits.LoginRate,
		LoginBurst:       fc.Limits.LoginBurst,
		MaxPerSource:     fc.Limits.MaxPerSource,
		StatusTTL:        fc.StatusCache.TTL,
		StatusStaleFor:   fc.StatusCache.StaleFor,
	}
	if fc.Blocking.Enabled {
		cfg.BlockAfter = fc.Blocking.After
		cfg.BlockFor = fc.Blocking.For
		for _, s := range fc.Blocking.NeverBlock {
			if p, err := parsePrefix(s); err == nil {
				cfg.NeverBlock = append(cfg.NeverBlock, p)
			}
		}
	}
	for _, r := range fc.Routes {
		cfg.Routes = append(cfg.Routes, Route(r))
	}
	return cfg
}

// parsePrefix accepts a prefix or a bare address, treating the latter as a
// host route so an operator does not have to type "/32" for a single machine.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a prefix", s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
