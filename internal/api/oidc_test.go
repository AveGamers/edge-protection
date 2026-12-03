package api

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/AveGamers/edge-protection/internal/auth"
)

// oidcTestServer builds a Server with an OIDC store configured (but disabled, so
// no network discovery runs) and the given mappings/policy, plus a user store we
// can pre-seed. It exercises provisionOIDCUser directly — the security-critical
// logic — without a real IdP.
func oidcTestServer(t *testing.T, cfg auth.OIDCConfig) (*Server, *auth.UserStore) {
	t.Helper()
	users, _ := auth.LoadUserStore(filepath.Join(t.TempDir(), "users.json"))
	store, err := auth.LoadOIDCStore(filepath.Join(t.TempDir(), "oidc.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enabled = false // keep discovery from running in the test
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	s := NewServer(Options{
		Auth: &auth.Authenticator{
			Provider: auth.ProviderLocal,
			Users:    users,
			Sessions: auth.NewSessionStore(auth.SessionConfig{}),
		},
		OIDC: store,
	})
	return s, users
}

func claims(username string, groups ...string) *auth.OIDCClaims {
	return &auth.OIDCClaims{Subject: "sub-" + username, PreferredUsername: username, Groups: groups}
}

func TestProvisionCreatesUserWithMappedRole(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{
		AutoProvision: true,
		RoleMappings:  []auth.RoleMapping{{Group: "edge-admins", Role: auth.RoleAdmin}},
		DefaultRole:   auth.RoleViewer,
	})
	u, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("alice", "edge-admins"))
	if err != nil {
		t.Fatalf("provision failed: %v", err)
	}
	if u.Role != auth.RoleAdmin || !u.OIDC {
		t.Fatalf("expected admin OIDC user, got %+v", u)
	}
	if stored, ok := users.Get("alice"); !ok || !stored.OIDC {
		t.Fatal("user was not persisted as OIDC")
	}
}

func TestProvisionRefusesLocalNameCollision(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	// A local (non-OIDC) account owns the name.
	h, _ := auth.HashPassword("local-password-1")
	_ = users.Put(auth.User{Username: "admin", Role: auth.RoleAdmin, PasswordHash: h})

	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("admin", "whatever")); err != errNameTaken {
		t.Fatalf("expected errNameTaken to protect the local account, got %v", err)
	}
}

func TestProvisionDeniesWhenNoRole(t *testing.T) {
	s, _ := oidcTestServer(t, auth.OIDCConfig{
		AutoProvision: true,
		RoleMappings:  []auth.RoleMapping{{Group: "edge-admins", Role: auth.RoleAdmin}},
		// no DefaultRole → a user in no mapped group gets nothing
	})
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("bob", "randoms")); err != errNoRole {
		t.Fatalf("expected errNoRole, got %v", err)
	}
}

func TestProvisionWithoutAutoProvisionNeedsAccount(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{
		AutoProvision: false,
		DefaultRole:   auth.RoleViewer,
	})
	// No account yet → refused.
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("carol")); err != errNoAccount {
		t.Fatalf("expected errNoAccount, got %v", err)
	}
	// Pre-create an OIDC account → now allowed, role re-applied from policy.
	_ = users.Put(auth.User{Username: "carol", Role: auth.RoleViewer, OIDC: true})
	if u, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("carol")); err != nil || u.Role != auth.RoleViewer {
		t.Fatalf("pre-existing OIDC account should log in, got %+v err=%v", u, err)
	}
}

func TestOIDCConfigIsAdminOnly(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("editor", "password-1234")
	if rec := c.do("GET", "/api/auth/oidc", nil); rec.Code != 403 {
		t.Fatalf("OIDC config must be admin-only, got %d", rec.Code)
	}
	// Status is public, though.
	if rec := newClient(t, s).do("GET", "/api/auth/oidc/status", nil); rec.Code != 200 {
		t.Fatalf("OIDC status should be public, got %d", rec.Code)
	}
}

func TestProvisionRefusesDifferentSubject(t *testing.T) {
	s, _ := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("alice")); err != nil {
		t.Fatal(err)
	}
	impostor := claims("alice")
	impostor.Subject = "someone-else"
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), impostor); err != errSubjectChanged {
		t.Fatalf("a different subject must not take over the account, got %v", err)
	}
}

func TestAutoProvisionRefusesUnboundAccount(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	_ = users.Put(auth.User{Username: "dave", Role: auth.RoleViewer, OIDC: true})
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("dave")); err != errSubjectChanged {
		t.Fatalf("an unbound account must not be claimed by name under auto-provisioning, got %v", err)
	}
}

func TestSubjectFollowsRenamedUsername(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("erin")); err != nil {
		t.Fatal(err)
	}
	_, _ = users.Update("erin", func(u *auth.User) error { u.Disabled = true; return nil })
	renamed := claims("erin-new")
	renamed.Subject = "sub-erin"
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), renamed); err != errDisabled {
		t.Fatalf("a renamed IdP user must resolve to their disabled account, got %v", err)
	}
	if _, ok := users.Get("erin-new"); ok {
		t.Fatal("a rename must not create a second account for the same subject")
	}
}

func TestIssuerMismatchIsRefused(t *testing.T) {
	s, _ := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	c := claims("frank")
	c.Issuer = "https://idp-a.example"
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), c); err != nil {
		t.Fatal(err)
	}
	other := claims("frank")
	other.Issuer = "https://idp-b.example"
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), other); err != errSubjectChanged {
		t.Fatalf("the same subject from another issuer must not sign in, got %v", err)
	}
}

func TestOIDCRoleChangeEndsExistingSessions(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{
		AutoProvision: true,
		RoleMappings:  []auth.RoleMapping{{Group: "edge-admins", Role: auth.RoleAdmin}},
		DefaultRole:   auth.RoleViewer,
	})
	viewer, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("gina"))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := s.auth.IssueSession(viewer)
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("gina", "edge-admins")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.auth.ResolveSession(old); err == nil {
		t.Fatal("a viewer session must not silently become an admin session")
	}
	if u, _ := users.Get("gina"); u.Role != auth.RoleAdmin {
		t.Fatal("role must follow the IdP groups")
	}
}

func TestLosingAllGroupsEndsSessions(t *testing.T) {
	s, _ := oidcTestServer(t, auth.OIDCConfig{
		AutoProvision: true,
		RoleMappings:  []auth.RoleMapping{{Group: "edge-admins", Role: auth.RoleAdmin}},
	})
	admin, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("hana", "edge-admins"))
	if err != nil {
		t.Fatal(err)
	}
	token, _ := s.auth.IssueSession(admin)
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("hana")); err != errNoRole {
		t.Fatalf("want errNoRole, got %v", err)
	}
	if _, _, err := s.auth.ResolveSession(token); err == nil {
		t.Fatal("a denied identity must lose its existing sessions")
	}
}

func TestStableUsernameLinksLegacyAccountUnderAutoProvision(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer, UsernameClaim: "sub"})
	_ = users.Put(auth.User{Username: "sub-ivan", Role: auth.RoleViewer, OIDC: true})
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("ivan")); err != nil {
		t.Fatalf("a legacy account named by the subject must be linked, got %v", err)
	}
	if u, _ := users.Get("sub-ivan"); u.OIDCSubject != "sub-ivan" {
		t.Fatal("the account must now be bound to the subject")
	}
}

func TestRefusedLastAdminDowngradeStillEndsSessions(t *testing.T) {
	s, _ := oidcTestServer(t, auth.OIDCConfig{
		AutoProvision: true,
		RoleMappings:  []auth.RoleMapping{{Group: "edge-admins", Role: auth.RoleAdmin}},
		DefaultRole:   auth.RoleViewer,
	})
	admin, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("lea", "edge-admins"))
	if err != nil {
		t.Fatal(err)
	}
	token, _ := s.auth.IssueSession(admin)
	// lea is the only admin, so the store refuses the downgrade to viewer.
	_, _ = s.provisionOIDCUser(s.oidc.store.Config(), claims("lea"))
	if _, _, err := s.auth.ResolveSession(token); err == nil {
		t.Fatal("an admin session must end once the IdP withdraws admin, even if the downgrade is refused")
	}
}

func TestUpgradedLegacyAccountLinksOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.json")
	// A user file from before subject binding: no ID, no subject.
	legacy := `[{"username":"mona","role":"admin","oidc":true}]`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	users, err := auth.LoadUserStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := auth.LoadOIDCStore(filepath.Join(dir, "oidc.json"))
	_ = store.Save(auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleAdmin})
	s := NewServer(Options{
		Auth: &auth.Authenticator{Provider: auth.ProviderLocal, Users: users, Sessions: auth.NewSessionStore(auth.SessionConfig{})},
		OIDC: store,
	})
	if _, err := s.provisionOIDCUser(store.Config(), claims("mona")); err != nil {
		t.Fatalf("an upgraded legacy account must link on its first login, got %v", err)
	}
	impostor := claims("mona")
	impostor.Subject = "someone-else"
	if _, err := s.provisionOIDCUser(store.Config(), impostor); err == nil {
		t.Fatal("after linking, another identity must not get the account")
	}
}

func TestDisabledAccountKeepsReLink(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	_ = users.Put(auth.User{Username: "nora", Role: auth.RoleViewer, OIDC: true, OIDCRelink: true, Disabled: true})
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("nora")); err != errDisabled {
		t.Fatalf("want errDisabled, got %v", err)
	}
	if u, _ := users.Get("nora"); u.OIDCSubject != "" || !u.OIDCRelink {
		t.Fatal("a denied login must not consume the re-link")
	}
}

func TestLegacyAccountUnderOtherNameBlocksAutoProvision(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleAdmin, UsernameClaim: "email"})
	_ = users.Put(auth.User{Username: "otto@example.com", Role: auth.RoleViewer, OIDC: true, Disabled: true})
	c := claims("otto")
	c.Email = "otto@example.com" // unverified: email mode falls back to the subject
	if _, err := s.provisionOIDCUser(s.oidc.store.Config(), c); err == nil {
		t.Fatal("a suspended legacy account must not be bypassed by a fresh auto-provisioned one")
	}
	if _, ok := users.Get(c.Subject); ok {
		t.Fatal("no new account may be created")
	}
}

func TestOIDCPolicyChangeEndsSSOSessions(t *testing.T) {
	s, _ := oidcTestServer(t, auth.OIDCConfig{AutoProvision: true, DefaultRole: auth.RoleViewer})
	u, err := s.provisionOIDCUser(s.oidc.store.Config(), claims("paul"))
	if err != nil {
		t.Fatal(err)
	}
	token, _ := s.auth.IssueSession(u)
	if !oidcPolicyChanged(auth.OIDCConfig{DefaultRole: auth.RoleViewer}, auth.OIDCConfig{}) {
		t.Fatal("removing the default role is a policy change")
	}
	if oidcPolicyChanged(auth.OIDCConfig{ButtonLabel: "a"}, auth.OIDCConfig{ButtonLabel: "b"}) {
		t.Fatal("the button label is cosmetic")
	}
	s.endOIDCSessions()
	if _, _, err := s.auth.ResolveSession(token); err == nil {
		t.Fatal("SSO sessions must end after a policy change")
	}
}

func TestOIDCPolicyChangeNeedsLocalRecoveryAdmin(t *testing.T) {
	s, users := oidcTestServer(t, auth.OIDCConfig{DefaultRole: auth.RoleViewer})
	_ = users.Put(auth.User{Username: "sso-admin", Role: auth.RoleAdmin, OIDC: true})
	tok, _ := s.auth.Sessions.Create("sso-admin", auth.RoleAdmin)
	sess, _ := s.auth.Sessions.Lookup(tok)
	c := &client{t: t, h: s.Handler(), jar: []*http.Cookie{{Name: SessionCookieName, Value: tok}}, csrf: sess.CSRFToken}
	if u, _ := users.Get("sso-admin"); u.SessionEpoch != 0 {
		// Put assigns a random epoch to new users; align the hand-made session.
		tok2, _ := s.auth.Sessions.CreateAt("sso-admin", auth.RoleAdmin, u.SessionEpoch)
		sess2, _ := s.auth.Sessions.Lookup(tok2)
		c.jar, c.csrf = []*http.Cookie{{Name: SessionCookieName, Value: tok2}}, sess2.CSRFToken
	}
	if rec := c.do("PUT", "/api/auth/oidc", auth.OIDCConfig{DefaultRole: auth.RoleAdmin}); rec.Code != http.StatusConflict {
		t.Fatalf("a policy change without a local recovery admin must be refused: %d %s", rec.Code, rec.Body)
	}
}

func TestLastLocalAdminProtectedWhileSSOEnabled(t *testing.T) {
	s, _ := testServer(t)
	store, _ := auth.LoadOIDCStore(filepath.Join(t.TempDir(), "oidc.json"))
	s.oidc = &oidcRuntime{store: store, flights: auth.NewOIDCFlights()}
	if err := store.Save(auth.OIDCConfig{Enabled: true, Issuer: "https://idp.example", ClientID: "edge",
		RedirectURL: "https://edge.example/api/auth/oidc/callback", DefaultRole: auth.RoleViewer}); err != nil {
		t.Fatal(err)
	}
	_, _ = s.auth.Users.Create(auth.User{Username: "sso-admin", Role: auth.RoleAdmin, OIDC: true})
	c := newClient(t, s)
	c.login("admin", "password-1234")
	if rec := c.do("PATCH", "/api/users/editor", map[string]string{"role": "viewer"}); rec.Code != http.StatusOK {
		t.Fatalf("unrelated changes stay allowed: %d %s", rec.Code, rec.Body)
	}
	if !s.removesLastRecoveryAdmin("admin") {
		t.Fatal("the only local admin must count as the last recovery admin while SSO is on")
	}
	h, _ := auth.HashPassword("password-1234")
	_ = s.auth.Users.Put(auth.User{Username: "admin2", Role: auth.RoleAdmin, PasswordHash: h})
	if s.removesLastRecoveryAdmin("admin") {
		t.Fatal("with a second local admin, the first may be changed")
	}
}
