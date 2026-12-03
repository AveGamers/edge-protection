package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCProvider is a live OIDC client built from an OIDCConfig: it has done
// discovery against the issuer and can start a login and verify a callback. It
// is rebuilt whenever the configuration changes.
type OIDCProvider struct {
	cfg      OIDCConfig
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
}

// NewOIDCProvider performs OIDC discovery and returns a ready provider. It makes
// a network call to the issuer, so it takes a context with a timeout.
func NewOIDCProvider(ctx context.Context, cfg OIDCConfig) (*OIDCProvider, error) {
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC discovery against %s: %w", cfg.Issuer, err)
	}
	return &OIDCProvider{
		cfg:      cfg,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       cfg.scopes(),
		},
	}, nil
}

// Config returns the configuration this provider was built from.
func (p *OIDCProvider) Config() OIDCConfig { return p.cfg }

// AuthCodeURL builds the redirect to the IdP, carrying state, nonce and a PKCE
// challenge. PKCE protects the code even though this is a confidential client —
// defence in depth, and required by some IdPs.
func (p *OIDCProvider) AuthCodeURL(state, nonce, pkceVerifier string) string {
	return p.oauth.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", pkceChallenge(pkceVerifier)),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

// OIDCClaims is the subset of ID-token claims the control plane uses.
type OIDCClaims struct {
	Issuer  string
	Subject string
	Email   string
	// EmailVerified is true only for an explicit boolean email_verified claim.
	EmailVerified     bool
	PreferredUsername string
	Name              string
	Groups            []string
}

// Exchange swaps an authorization code for tokens, verifies the ID token
// (signature via the IdP's JWKS, issuer, audience, expiry) and checks the nonce,
// then returns the claims. A failure here means the callback is not trustworthy.
func (p *OIDCProvider) Exchange(ctx context.Context, code, nonce, pkceVerifier string) (*OIDCClaims, error) {
	tok, err := p.oauth.Exchange(ctx, code,
		oauth2.SetAuthURLParam("code_verifier", pkceVerifier))
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC token exchange: %w", err)
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("auth: OIDC response carried no id_token")
	}
	idt, err := p.verifier.Verify(ctx, rawID)
	if err != nil {
		return nil, fmt.Errorf("auth: verifying ID token: %w", err)
	}
	if idt.Nonce != nonce {
		return nil, errors.New("auth: OIDC nonce mismatch")
	}

	var raw map[string]any
	if err := idt.Claims(&raw); err != nil {
		return nil, fmt.Errorf("auth: reading ID-token claims: %w", err)
	}
	return &OIDCClaims{
		Issuer:            idt.Issuer,
		Subject:           idt.Subject,
		Email:             strClaim(raw, "email"),
		EmailVerified:     raw["email_verified"] == true,
		PreferredUsername: strClaim(raw, "preferred_username"),
		Name:              strClaim(raw, "name"),
		Groups:            groupsFromClaim(raw, p.cfg.groupsClaim()),
	}, nil
}

// Username resolves the account name for a set of claims, honouring the
// configured username claim and falling back sensibly so a user always gets a
// stable, non-empty name.
func (c OIDCConfig) Username(cl *OIDCClaims) string {
	switch c.UsernameClaim {
	case "email":
		// Never fall back to another claim: in email mode the name must be a
		// verified address, or the immutable subject.
		if cl.Email != "" && cl.EmailVerified {
			return cl.Email
		}
		return cl.Subject
	case "sub":
		return cl.Subject
	}
	// Default preference order.
	if cl.PreferredUsername != "" {
		return cl.PreferredUsername
	}
	if cl.Email != "" && cl.EmailVerified {
		return cl.Email
	}
	return cl.Subject
}

// StableUsername reports whether Username yields only names the user cannot
// edit: the subject, or in email mode a verified address (else the subject).
func (c OIDCConfig) StableUsername() bool {
	return c.UsernameClaim == "sub" || c.UsernameClaim == "email"
}

func strClaim(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// groupsFromClaim reads the groups claim, tolerating both a list of strings and
// a single string (some IdPs emit one or the other).
func groupsFromClaim(m map[string]any, key string) []string {
	switch v := m[key].(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, g := range v {
			if s, ok := g.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	case string:
		if v != "" {
			return []string{v}
		}
	}
	return nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// --- in-flight login state -------------------------------------------------

// oidcFlight is the server-side state of one login in progress: the values the
// callback must match against, plus where to send the user afterwards.
type oidcFlight struct {
	nonce    string
	pkce     string
	returnTo string
	created  time.Time
}

// maxOIDCFlights bounds unauthenticated login initiations held in memory.
// Expired entries are only swept when the map is full, so cleanup is not paid
// on every request.
const maxOIDCFlights = 2000

// ErrTooManyFlights means too many logins are in progress at once.
var ErrTooManyFlights = errors.New("auth: too many OIDC logins in progress")

// OIDCFlights holds in-progress logins keyed by their state parameter, with a
// short TTL. edged is a single process, so an in-memory map is enough and avoids
// putting the nonce/PKCE verifier into a cookie.
type OIDCFlights struct {
	mu  sync.Mutex
	m   map[string]oidcFlight
	ttl time.Duration
}

func NewOIDCFlights() *OIDCFlights {
	return &OIDCFlights{m: make(map[string]oidcFlight), ttl: 10 * time.Minute}
}

// Start mints a new login: random state, nonce and PKCE verifier, stored for the
// callback to consume.
func (f *OIDCFlights) Start(returnTo string) (state, nonce, pkce string, err error) {
	state, err = randToken()
	if err != nil {
		return "", "", "", err
	}
	nonce, err = randToken()
	if err != nil {
		return "", "", "", err
	}
	pkce, err = randToken()
	if err != nil {
		return "", "", "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.m) >= maxOIDCFlights {
		f.gcLocked()
		if len(f.m) >= maxOIDCFlights {
			return "", "", "", ErrTooManyFlights
		}
	}
	f.m[state] = oidcFlight{nonce: nonce, pkce: pkce, returnTo: returnTo, created: time.Now()}
	return state, nonce, pkce, nil
}

// Take consumes the flight for a state, returning its values. It can be used
// only once, and only within the TTL — a replayed or stale callback fails.
func (f *OIDCFlights) Take(state string) (nonce, pkce, returnTo string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.m[state]
	if !ok {
		return "", "", "", false
	}
	delete(f.m, state)
	if time.Since(fl.created) > f.ttl {
		return "", "", "", false
	}
	return fl.nonce, fl.pkce, fl.returnTo, true
}

func (f *OIDCFlights) gcLocked() {
	for k, v := range f.m {
		if time.Since(v.created) > f.ttl {
			delete(f.m, k)
		}
	}
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
