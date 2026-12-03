package threatfeed

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AveGamers/edge-protection/internal/netutil"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ProviderConfig is the per-source configuration.
type ProviderConfig struct {
	Enabled bool `json:"enabled"`
	// APIKey is required by some providers (AbuseIPDB, CrowdSec). Write-only over
	// the API.
	APIKey string `json:"apiKey,omitempty"`
	// URL overrides a provider's endpoint where that makes sense (CrowdSec LAPI).
	// Optional; a provider falls back to its default when empty.
	URL string `json:"url,omitempty"`
	// HasKey is set only in the redacted view, so the UI can show "key stored"
	// without the key itself. Never persisted.
	HasKey bool `json:"hasKey,omitempty"`
}

// Config is the persisted protection configuration.
type Config struct {
	Enabled      bool                      `json:"enabled"`
	RefreshHours int                       `json:"refreshHours,omitempty"`
	Providers    map[string]ProviderConfig `json:"providers,omitempty"`
	// WhitelistCIDR are never blocked by feeds. WhitelistUsernames are never
	// blocked by the sentry (matched at login); enforced there, not here.
	WhitelistCIDR      []netip.Prefix `json:"whitelistCIDR,omitempty"`
	WhitelistUsernames []string       `json:"whitelistUsernames,omitempty"`
	// GeoCountries are ISO 3166-1 alpha-2 codes to block, consumed by the GeoIP
	// provider. Enforced soft (in edge-sentry), so a whitelisted username still
	// gets in.
	GeoCountries []string `json:"geoCountries,omitempty"`
}

// MaxRefreshHours caps the refresh interval (one week).
const MaxRefreshHours = 24 * 7

func (c Config) refresh() time.Duration {
	if c.RefreshHours <= 0 || c.RefreshHours > MaxRefreshHours {
		return DefaultRefresh
	}
	return time.Duration(c.RefreshHours) * time.Hour
}

// redacted strips secrets for the API: each provider's key becomes "" and a
// separate set-flag tells the UI whether one is stored.
func (c Config) redacted() Config {
	cp := c
	cp.Providers = make(map[string]ProviderConfig, len(c.Providers))
	for id, pc := range c.Providers {
		pc.HasKey = pc.APIKey != ""
		pc.APIKey = ""
		cp.Providers[id] = pc
	}
	return cp
}

// Store persists the protection config to JSON.
type Store struct {
	path string
	mu   sync.RWMutex
	cfg  Config
}

// LoadStore opens or initialises the store.
func LoadStore(path string) (*Store, error) {
	s := &Store{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.cfg); err != nil {
		return nil, err
	}
	return s, nil
}

// Config returns the current configuration (with secrets, for internal use).
func (s *Store) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Redacted returns the configuration without secrets, for the API.
func (s *Store) Redacted() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.redacted()
}

// Save persists a new configuration. An empty API key for a provider keeps the
// stored one, so an admin can edit toggles without re-entering keys.
func (s *Store) Save(c Config) error {
	if c.RefreshHours < 0 || c.RefreshHours > MaxRefreshHours {
		return fmt.Errorf("refreshHours must be between 1 and %d (0 = default)", MaxRefreshHours)
	}
	for _, p := range c.WhitelistCIDR {
		if _, err := netutil.NormalizePrefix(p); err != nil {
			return fmt.Errorf("whitelist: %w", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, pc := range c.Providers {
		pc.HasKey = false // never persisted; it is a redacted-view flag only
		if pc.APIKey == "" {
			if old, ok := s.cfg.Providers[id]; ok && old.APIKey != "" {
				pc.APIKey = old.APIKey
			}
		}
		c.Providers[id] = pc
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.cfg = c
	return nil
}

// Usernames returns the login whitelist, for the sentry to consult.
func (s *Store) Usernames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.cfg.WhitelistUsernames...)
}
