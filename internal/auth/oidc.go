package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// OIDC support runs *alongside* local login, not instead of it. The login page
// keeps the password form and, when OIDC is configured, adds a button that
// delegates to the identity provider (PocketID, Authentik, any compliant OIDC
// server). Roles come from the provider through a mapping the operator defines:
// a claim (usually "groups") whose values are matched against a list of
// group→role rules, with a default for anyone who matches none.
//
// The mapping is deliberately data, not code: the operator names the groups as
// they exist in their IdP and picks the edge role each grants. That is the
// "maximum freedom" the design calls for — we impose no naming convention.

// RoleMapping grants an edge role to everyone carrying a given group value in
// the configured groups claim.
type RoleMapping struct {
	Group string `json:"group"`
	Role  Role   `json:"role"`
}

// OIDCConfig is the persisted OIDC settings. The client secret is stored but
// never returned through the API (write-only, like the alert webhook).
type OIDCConfig struct {
	Enabled      bool   `json:"enabled"`
	Issuer       string `json:"issuer"`       // e.g. https://id.example.com
	ClientID     string `json:"clientID"`     //
	ClientSecret string `json:"clientSecret"` // write-only over the API
	RedirectURL  string `json:"redirectURL"`  // https://edge…/api/auth/oidc/callback

	// Scopes requested; openid is always included. Default adds profile, email,
	// groups.
	Scopes []string `json:"scopes,omitempty"`

	// GroupsClaim is the ID-token claim holding the user's groups. Default
	// "groups". Some IdPs use "roles" or a namespaced claim — hence configurable.
	GroupsClaim string `json:"groupsClaim,omitempty"`

	// UsernameClaim is the claim used as the account username. Default
	// "preferred_username", falling back to email then sub at provision time.
	UsernameClaim string `json:"usernameClaim,omitempty"`

	// RoleMappings maps IdP group values to edge roles. When several match, the
	// highest role wins.
	RoleMappings []RoleMapping `json:"roleMappings,omitempty"`

	// DefaultRole is granted to an authenticated user who matches no mapping.
	// Empty means "no access unless a mapping matches" — the strict stance.
	// Not omitempty: the UI fills missing fields with its own defaults, so an
	// explicit "no default role" must reach it.
	DefaultRole Role `json:"defaultRole"`

	// AutoProvision creates a local account on first OIDC login. When false, the
	// account must already exist (matched by username) or the login is refused.
	AutoProvision bool `json:"autoProvision"`

	// ButtonLabel is the text on the login button, e.g. "Mit Authentik anmelden".
	ButtonLabel string `json:"buttonLabel,omitempty"`
}

// scopes returns the effective scope list, always including openid.
func (c OIDCConfig) scopes() []string {
	if len(c.Scopes) == 0 {
		return []string{"openid", "profile", "email", "groups"}
	}
	has := false
	for _, s := range c.Scopes {
		if s == "openid" {
			has = true
		}
	}
	if !has {
		return append([]string{"openid"}, c.Scopes...)
	}
	return c.Scopes
}

func (c OIDCConfig) groupsClaim() string {
	if c.GroupsClaim == "" {
		return "groups"
	}
	return c.GroupsClaim
}

// RoleForGroups resolves the edge role for a set of IdP groups: the highest role
// any matching mapping grants, or DefaultRole if none match. The second return
// is false when the user gets no role at all (no match and no default) — that
// user must be refused.
func (c OIDCConfig) RoleForGroups(groups []string) (Role, bool) {
	best := Role("")
	bestRank := -1
	for _, g := range groups {
		for _, m := range c.RoleMappings {
			if m.Group == g && m.Role.Valid() {
				if r := roleRank(m.Role); r > bestRank {
					best, bestRank = m.Role, r
				}
			}
		}
	}
	if bestRank >= 0 {
		return best, true
	}
	if c.DefaultRole.Valid() {
		return c.DefaultRole, true
	}
	return "", false
}

func roleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleEditor:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// Validate checks a configuration is coherent before it is stored or activated.
func (c OIDCConfig) Validate() error {
	if !c.Enabled {
		return nil // a disabled config need not be complete
	}
	if c.Issuer == "" || c.ClientID == "" {
		return errors.New("issuer and client ID are required")
	}
	if c.RedirectURL == "" {
		return errors.New("redirect URL is required")
	}
	if !c.AutoProvision && !c.DefaultRole.Valid() && len(c.RoleMappings) == 0 {
		return errors.New("with auto-provisioning off you need existing accounts, or add role mappings")
	}
	for _, m := range c.RoleMappings {
		if !m.Role.Valid() {
			return fmt.Errorf("mapping for group %q has an invalid role %q", m.Group, m.Role)
		}
	}
	if c.DefaultRole != "" && !c.DefaultRole.Valid() {
		return fmt.Errorf("invalid default role %q", c.DefaultRole)
	}
	return nil
}

// redacted returns a copy safe to serialise to the API: the secret is replaced
// with whether one is set, never the value.
func (c OIDCConfig) redacted() OIDCConfig {
	c.ClientSecret = ""
	return c
}

// OIDCStore persists the OIDC configuration to a JSON file (0600, since it holds
// a client secret). Safe for concurrent use.
type OIDCStore struct {
	path string
	mu   sync.RWMutex
	cfg  OIDCConfig
}

// LoadOIDCStore opens or initialises the store at path.
func LoadOIDCStore(path string) (*OIDCStore, error) {
	s := &OIDCStore{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("auth: reading OIDC config: %w", err)
	}
	if err := json.Unmarshal(data, &s.cfg); err != nil {
		return nil, fmt.Errorf("auth: parsing OIDC config: %w", err)
	}
	return s, nil
}

// Config returns the current configuration (including the secret, for internal
// use building the provider).
func (s *OIDCStore) Config() OIDCConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Redacted returns the configuration with the secret stripped, for the API.
func (s *OIDCStore) Redacted() OIDCConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.redacted()
}

// Save validates and persists a new configuration. If the incoming secret is
// empty but one is already stored, the stored secret is kept — so an admin can
// edit other fields from the API without re-entering the secret.
func (s *OIDCStore) Save(c OIDCConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.ClientSecret == "" {
		c.ClientSecret = s.cfg.ClientSecret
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
