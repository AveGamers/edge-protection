package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AveGamers/edge-protection/internal/auth"
)

// Reasons an OIDC login is refused. These are shown to the user on the login
// page, so they are plain English and reveal nothing sensitive.
var (
	errNoIdentity     = errors.New("no username in token")
	errNoRole         = errors.New("no matching role; access denied")
	errNameTaken      = errors.New("a local account already uses this name")
	errNoAccount      = errors.New("no account exists and auto-provisioning is off")
	errDisabled       = errors.New("account is disabled")
	errSubjectChanged = errors.New("account is not linked to this identity; ask an admin to remove it so it can be re-created")
)

// oidcStateCookie ties a login flight to the browser that started it, so an
// attacker cannot complete their own flight in a victim's browser.
const oidcStateCookie = "edge_oidc_state"

func boolStr(b bool) string          { return strconv.FormatBool(b) }
func urlQueryEscape(s string) string { return url.QueryEscape(s) }

// oidcRuntime holds the OIDC configuration store, the in-flight login state, and
// the live provider — rebuilt whenever the configuration changes. It is the one
// place OIDC state lives, so the Server struct stays uncluttered.
type oidcRuntime struct {
	store   *auth.OIDCStore
	flights *auth.OIDCFlights

	mu       sync.RWMutex
	provider *auth.OIDCProvider
	cfg      auth.OIDCConfig // the policy the provider was built from
	lastErr  string
}

// newOIDCRuntime builds the runtime and attempts an initial provider build if
// OIDC is already enabled in the stored config. A build failure is not fatal:
// the config is kept, the error is surfaced through the status endpoint, and an
// admin can fix and re-save.
func newOIDCRuntime(store *auth.OIDCStore) *oidcRuntime {
	rt := &oidcRuntime{store: store, flights: auth.NewOIDCFlights()}
	if store.Config().Enabled {
		rt.reload()
	}
	return rt
}

// reload rebuilds the provider from the current config (discovery included).
func (rt *oidcRuntime) reload() {
	// The config is read under the lock, so concurrent saves always publish
	// the newest one, never an older snapshot over a newer one.
	rt.mu.Lock()
	defer rt.mu.Unlock()
	cfg := rt.store.Config()
	rt.cfg = cfg
	if !cfg.Enabled {
		rt.provider, rt.lastErr = nil, ""
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := auth.NewOIDCProvider(ctx, cfg)
	if err != nil {
		rt.provider, rt.lastErr = nil, err.Error()
		return
	}
	rt.provider, rt.lastErr = p, ""
}

func (rt *oidcRuntime) current() (*auth.OIDCProvider, string) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.provider, rt.lastErr
}

// --- public status: the login page needs to know whether to show the button --

func (s *Server) handleOIDCStatus(w http.ResponseWriter, _ *http.Request) {
	if s.oidc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	cfg := s.oidc.store.Config()
	provider, _ := s.oidc.current()
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     cfg.Enabled && provider != nil,
		"buttonLabel": cfg.ButtonLabel,
		"loginURL":    "/api/auth/oidc/login",
	})
}

// --- admin config ----------------------------------------------------------

func (s *Server) handleOIDCConfigGet(w http.ResponseWriter, _ *http.Request) {
	if s.oidc == nil {
		writeError(w, http.StatusServiceUnavailable, "OIDC is not available")
		return
	}
	_, lastErr := s.oidc.current()
	cfg := s.oidc.store.Redacted()
	writeJSON(w, http.StatusOK, map[string]any{
		"config":        cfg,
		"secretSet":     s.oidc.store.Config().ClientSecret != "",
		"providerError": lastErr,
	})
}

func (s *Server) handleOIDCConfigSet(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		writeError(w, http.StatusServiceUnavailable, "OIDC is not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	var cfg auth.OIDCConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if !s.stillAdmin(r) {
		writeError(w, http.StatusUnauthorized, "session no longer valid")
		return
	}
	before := s.oidc.store.Config()
	effective := cfg
	if effective.ClientSecret == "" {
		effective.ClientSecret = before.ClientSecret // the store keeps the secret too
	}
	changed := oidcPolicyChanged(before, effective)
	// A policy change ends every SSO session, possibly the caller's. Without a
	// local admin who can still sign in, that could lock everyone out.
	if changed && !s.hasLocalRecoveryAdmin() {
		writeError(w, http.StatusConflict, "create an enabled local admin account with a password first; it is the way back in if SSO stops working")
		return
	}
	// Commit, invalidate the running provider and end SSO sessions under the
	// runtime lock: a callback finishing under the old policy either completes
	// before (and its session is swept) or finds no provider and is refused.
	// Discovery for the new policy runs afterwards.
	s.oidc.mu.Lock()
	err := s.oidc.store.Save(cfg)
	if err == nil && changed {
		s.oidc.provider = nil
		s.endOIDCSessions()
	}
	s.oidc.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Rebuild the live provider and report a discovery failure straight back, so
	// the admin sees at once whether the issuer and client are reachable. A
	// cosmetic save keeps the running provider: a discovery hiccup must not
	// take working SSO offline.
	if changed || func() bool { p, _ := s.oidc.current(); return p == nil }() {
		s.oidc.reload()
	}
	_, lastErr := s.oidc.current()
	s.recordAudit(r, sess.Username, "oidc-config", "ok", "enabled="+boolStr(cfg.Enabled))
	if lastErr != "" {
		writeError(w, http.StatusBadGateway, "saved, but the provider could not be reached: "+lastErr)
		return
	}
	writeJSON(w, http.StatusOK, s.oidc.store.Redacted())
}

// --- login + callback (browser redirects, no auth) -------------------------

// oidcPolicyChanged reports whether who may sign in, or with which role,
// may have changed. Cosmetic fields (button label) do not count.
func oidcPolicyChanged(a, b auth.OIDCConfig) bool {
	a.ButtonLabel, b.ButtonLabel = "", ""
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA != nil || errB != nil || !bytes.Equal(ja, jb)
}

// hasLocalRecoveryAdmin reports whether an enabled, password-based admin
// exists, other than the excluded account.
func (s *Server) hasLocalRecoveryAdmin(exclude ...string) bool {
	for _, u := range s.auth.Users.List() {
		if len(exclude) > 0 && u.Username == exclude[0] {
			continue
		}
		if u.Role == auth.RoleAdmin && !u.Disabled && !u.OIDC && !u.Service {
			if full, ok := s.auth.Users.Get(u.Username); ok && full.PasswordHash != "" {
				return true
			}
		}
	}
	return false
}

// removesLastRecoveryAdmin reports whether demoting, disabling or deleting
// username would leave SSO-enabled nodes without a local way back in.
func (s *Server) removesLastRecoveryAdmin(username string) bool {
	if s.oidc == nil || !s.oidc.store.Config().Enabled {
		return false
	}
	return s.hasLocalRecoveryAdmin() && !s.hasLocalRecoveryAdmin(username)
}

// endOIDCSessions ends every SSO session: sessions were granted under the old
// policy, so after disabling OIDC or tightening role mappings they must not
// keep their access until expiry.
func (s *Server) endOIDCSessions() {
	for _, u := range s.auth.Users.List() {
		if !u.OIDC {
			continue
		}
		s.auth.Sessions.DestroyUser(u.Username)
		_, _ = s.auth.Users.Update(u.Username, func(u *auth.User) error { u.SessionEpoch++; return nil })
	}
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	provider := s.oidcReady(w)
	if provider == nil {
		return
	}
	if !s.sourceLimit.Reserve("oidc:" + clientNetwork(r)) {
		writeError(w, http.StatusTooManyRequests, "too many sign-in attempts; try again later")
		return
	}
	returnTo := safeReturn(r.URL.Query().Get("next"))
	state, nonce, pkce, err := s.oidc.flights.Start(returnTo)
	if errors.Is(err, auth.ErrTooManyFlights) {
		writeError(w, http.StatusServiceUnavailable, "too many sign-ins in progress; try again shortly")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not start login")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    state,
		Path:     "/api/auth/oidc/",
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	http.Redirect(w, r, provider.AuthCodeURL(state, nonce, pkce), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	provider := s.oidcReady(w)
	if provider == nil {
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// The IdP declined (user cancelled, consent denied, …).
		redirectLoginError(w, r, e)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Path: "/api/auth/oidc/", MaxAge: -1})
	c, err := r.Cookie(oidcStateCookie)
	if err != nil || c.Value == "" || !auth.ConstantTimeEqual(c.Value, q.Get("state")) {
		redirectLoginError(w, r, "login session mismatch")
		return
	}
	nonce, pkce, returnTo, ok := s.oidc.flights.Take(q.Get("state"))
	if !ok {
		redirectLoginError(w, r, "login expired")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	claims, err := provider.Exchange(ctx, q.Get("code"), nonce, pkce)
	if err != nil {
		s.recordAudit(r, "", "oidc-login", "failed", err.Error())
		redirectLoginError(w, r, "sign-in failed")
		return
	}

	user, token, err := s.finishOIDCLogin(provider, claims)
	if errors.Is(err, errConfigChanged) {
		redirectLoginError(w, r, "sign-in configuration changed; try again")
		return
	}
	if err != nil {
		s.recordAudit(r, claims.Subject, "oidc-login", "denied", err.Error())
		redirectLoginError(w, r, err.Error())
		return
	}
	s.setSessionCookie(w, token, s.auth.Sessions.AbsoluteTTL())
	s.recordAudit(r, user.Username, "oidc-login", "ok", string(user.Role))
	http.Redirect(w, r, returnTo, http.StatusFound)
}

// provisionOIDCUser maps claims to an account, honouring the role mapping and
// the auto-provision policy — and refusing the two unsafe cases: a name that
// collides with a local account, and a user who maps to no role at all.
var errConfigChanged = errors.New("OIDC configuration changed during sign-in")

// finishOIDCLogin provisions and issues the session while holding the runtime
// read lock, so a config change cannot land between the generation check and
// the session: the exchange may have taken seconds.
func (s *Server) finishOIDCLogin(provider *auth.OIDCProvider, claims *auth.OIDCClaims) (auth.User, string, error) {
	s.oidc.mu.RLock()
	defer s.oidc.mu.RUnlock()
	if s.oidc.provider != provider || !s.oidc.cfg.Enabled {
		return auth.User{}, "", errConfigChanged
	}
	user, err := s.provisionOIDCUser(s.oidc.cfg, claims)
	if err != nil {
		return auth.User{}, "", err
	}
	token, err := s.auth.IssueSession(user)
	return user, token, err
}

// legacyCandidate reports whether an unbound OIDC account exists under one of
// the identity's other names.
func (s *Server) legacyCandidate(claims *auth.OIDCClaims, chosen string) bool {
	for _, name := range []string{claims.Subject, claims.Email, claims.PreferredUsername} {
		if name == "" || name == chosen {
			continue
		}
		if u, ok := s.auth.Users.Get(name); ok && u.OIDC && u.OIDCSubject == "" {
			return true
		}
	}
	return false
}

// boundOIDCUser returns the account bound to the claims' identity. Legacy
// bindings without an issuer match on subject alone.
func (s *Server) boundOIDCUser(claims *auth.OIDCClaims) (string, bool) {
	for _, u := range s.auth.Users.List() {
		if u.OIDC && u.OIDCSubject == claims.Subject && (u.OIDCIssuer == claims.Issuer || u.OIDCIssuer == "") {
			return u.Username, true
		}
	}
	return "", false
}

func (s *Server) provisionOIDCUser(cfg auth.OIDCConfig, claims *auth.OIDCClaims) (auth.User, error) {
	if claims.Subject == "" {
		return auth.User{}, errNoIdentity
	}
	username, bound := s.boundOIDCUser(claims)
	role, ok := cfg.RoleForGroups(claims.Groups)
	if !ok {
		// The IdP no longer grants any role: existing sessions end too, in
		// memory first so a failed write cannot keep them alive.
		if bound {
			s.auth.Sessions.DestroyUser(username)
			if _, err := s.auth.Users.Update(username, func(u *auth.User) error { u.SessionEpoch++; return nil }); err != nil {
				return auth.User{}, fmt.Errorf("%w (and revoking the account failed: %w)", errNoRole, err)
			}
		}
		return auth.User{}, errNoRole
	}
	if !bound {
		username = cfg.Username(claims)
		if username == "" {
			return auth.User{}, errNoIdentity
		}
		existing, exists := s.auth.Users.Get(username)
		switch {
		case exists && !existing.OIDC:
			return auth.User{}, errNameTaken
		case exists && existing.OIDCSubject == "" && (existing.OIDCRelink || !cfg.AutoProvision || cfg.StableUsername()):
			// An unbound account is linked by name only when that name is
			// trustworthy: either every OIDC account was created by an admin
			// (no auto-provisioning), or the name is a verified email or the
			// subject itself rather than an editable display name.
			return s.linkOIDCUser(username, claims, role)
		case exists:
			// Bound to another identity, or unbound while anyone in the IdP may
			// sign in: claiming it by name would allow a takeover.
			return auth.User{}, errSubjectChanged
		case !cfg.AutoProvision:
			return auth.User{}, errNoAccount
		case s.legacyCandidate(claims, username):
			// An unbound account under another of this identity's names (e.g.
			// its unverified email) needs an admin decision; auto-provisioning
			// a fresh account could revive a suspended user.
			return auth.User{}, errSubjectChanged
		}
		u, err := s.auth.Users.Create(auth.User{
			Username: username, Role: role, OIDC: true,
			OIDCSubject: claims.Subject, OIDCIssuer: claims.Issuer,
		})
		if errors.Is(err, auth.ErrUserExists) {
			return auth.User{}, errSubjectChanged // lost a race for the name
		}
		return u, err
	}
	return s.linkOIDCUser(username, claims, role)
}

// linkOIDCUser refreshes an OIDC account's role and binds it to the claims'
// identity. It fails if the account is bound to a different identity.
func (s *Server) linkOIDCUser(username string, claims *auth.OIDCClaims, role auth.Role) (auth.User, error) {
	// A role change ends the old sessions even if the stored change is then
	// refused (e.g. it would remove the last admin).
	if prev, ok := s.auth.Users.Get(username); ok && prev.Role != role {
		s.auth.Sessions.DestroyUser(username)
	}
	u, err := s.auth.Users.Update(username, func(u *auth.User) error {
		if !u.OIDC {
			return errNameTaken
		}
		if u.Disabled {
			return errDisabled // checked first: a denied login must not consume a re-link
		}
		if u.OIDCSubject != "" && u.OIDCSubject != claims.Subject ||
			u.OIDCIssuer != "" && u.OIDCIssuer != claims.Issuer {
			return errSubjectChanged
		}
		u.OIDCSubject, u.OIDCIssuer, u.OIDCRelink = claims.Subject, claims.Issuer, false
		if u.Role != role {
			// Existing sessions must not silently gain (or keep) a role.
			u.SessionEpoch++
		}
		u.Role = role // the IdP is the source of truth for an OIDC account's role
		u.MustChangePassword = false
		u.PasswordHash = "" // a leftover local password must never work for an IdP account
		return nil
	})
	if err != nil {
		return auth.User{}, err
	}
	if u.Disabled {
		return auth.User{}, errDisabled
	}
	return u, nil
}

func (s *Server) oidcReady(w http.ResponseWriter) *auth.OIDCProvider {
	if s.oidc == nil {
		http.Error(w, "OIDC is not configured", http.StatusNotFound)
		return nil
	}
	provider, _ := s.oidc.current()
	if provider == nil {
		http.Error(w, "OIDC is not available", http.StatusServiceUnavailable)
		return nil
	}
	return provider
}

// safeReturn keeps the post-login redirect on this site: a relative path only,
// never an absolute or protocol-relative URL, so it cannot be an open redirect.
// safeReturn accepts only same-origin absolute paths. Browsers treat a
// backslash like a slash and http.Redirect cleans dot segments afterwards, so
// any backslash or control character anywhere is refused, as is a leading "//".
func safeReturn(next string) string {
	if next == "" || len(next) > 512 || next[0] != '/' || strings.HasPrefix(next, "//") {
		return "/"
	}
	for _, r := range next {
		if r == '\\' || r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	if cleaned := path.Clean(next); strings.HasPrefix(cleaned, "//") {
		return "/"
	}
	return next
}

func redirectLoginError(w http.ResponseWriter, r *http.Request, reason string) {
	http.Redirect(w, r, "/login?error="+urlQueryEscape(reason), http.StatusFound)
}
