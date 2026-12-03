package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/auth"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

// fakeXDP is an in-memory XDPService for the API tests.
type fakeXDP struct {
	cfg     xdp.Config
	stats   xdp.Stats
	blocked map[string]bool
}

func newFakeXDP() *fakeXDP {
	return &fakeXDP{stats: xdp.Stats{PktsPassed: 1000, PktsDropped: 10, WouldDrop: 10}, blocked: map[string]bool{}}
}
func (f *fakeXDP) Stats() (xdp.Stats, error)   { return f.stats, nil }
func (f *fakeXDP) Config() (xdp.Config, error) { return f.cfg, nil }
func (f *fakeXDP) UpdateConfig(change func(*xdp.Config)) error {
	change(&f.cfg)
	return nil
}
func (f *fakeXDP) Blocklist() ([]xdp.BlockEntry, error) {
	var out []xdp.BlockEntry
	for p := range f.blocked {
		pref, _ := netip.ParsePrefix(p)
		out = append(out, xdp.BlockEntry{Prefix: pref})
	}
	return out, nil
}
func (f *fakeXDP) Block(p netip.Prefix, _ time.Duration, _ uint8) error {
	f.blocked[p.String()] = true
	return nil
}
func (f *fakeXDP) Unblock(p netip.Prefix) error     { delete(f.blocked, p.String()); return nil }
func (f *fakeXDP) Ports() ([]xdp.PortPolicy, error) { return nil, nil }
func (f *fakeXDP) Contains(a netip.Addr) (bool, error) {
	return f.blocked[netip.PrefixFrom(a, a.BitLen()).String()], nil
}

// testServer wires an API with fakes and a seeded set of users.
func testServer(t *testing.T) (*Server, *fakeXDP) {
	t.Helper()
	users, _ := auth.LoadUserStore(filepath.Join(t.TempDir(), "users.json"))
	seed := func(name string, role auth.Role) {
		h, _ := auth.HashPassword("password-1234")
		_ = users.Put(auth.User{Username: name, Role: role, PasswordHash: h})
	}
	seed("admin", auth.RoleAdmin)
	seed("editor", auth.RoleEditor)
	seed("viewer", auth.RoleViewer)

	audit, _ := auth.OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"), 100)
	fx := newFakeXDP()
	s := NewServer(Options{
		Auth: &auth.Authenticator{
			Provider: auth.ProviderLocal,
			Users:    users,
			Sessions: auth.NewSessionStore(auth.SessionConfig{}),
			Audit:    audit,
		},
		Audit: audit,
		XDP:   fx,
	})
	return s, fx
}

// client is a tiny test client that carries the session cookie and CSRF token.
type client struct {
	t    *testing.T
	h    http.Handler
	jar  []*http.Cookie
	csrf string
}

func (c *client) do(method, path string, body any) *httptest.ResponseRecorder {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	// Absorb any Set-Cookie into the jar.
	c.jar = append(c.jar, rec.Result().Cookies()...)
	return rec
}

func (c *client) login(username, password string) *httptest.ResponseRecorder {
	rec := c.do("POST", "/api/login", loginRequest{Username: username, Password: password})
	if rec.Code == http.StatusOK {
		var me meResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &me)
		c.csrf = me.CSRFToken
	}
	return rec
}

func newClient(t *testing.T, s *Server) *client {
	return &client{t: t, h: s.Handler()}
}

// --- tests -----------------------------------------------------------------

func TestHealthIsPublic(t *testing.T) {
	s, _ := testServer(t)
	rec := newClient(t, s).do("GET", "/api/health", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health returned %d", rec.Code)
	}
}

func TestUnauthenticatedIsRejected(t *testing.T) {
	s, _ := testServer(t)
	rec := newClient(t, s).do("GET", "/api/xdp/status", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated request got %d, want 401", rec.Code)
	}
}

func TestLoginAndAccess(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	if rec := c.login("viewer", "password-1234"); rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body)
	}
	if rec := c.do("GET", "/api/xdp/status", nil); rec.Code != http.StatusOK {
		t.Errorf("authenticated status got %d", rec.Code)
	}
}

func TestWrongPasswordIsGeneric(t *testing.T) {
	s, _ := testServer(t)
	rec := newClient(t, s).login("admin", "wrong")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rec.Code)
	}
	// The message must not reveal whether the user exists or the password was
	// the specific problem.
	if !bytes.Contains(rec.Body.Bytes(), []byte("invalid credentials")) {
		t.Errorf("unexpected error message: %s", rec.Body)
	}
}

func TestViewerCannotMutate(t *testing.T) {
	// RBAC: a viewer may read the config but not change it.
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("viewer", "password-1234")
	rec := c.do("PUT", "/api/xdp/config", xdp.Config{Enforce: true})
	if rec.Code != http.StatusForbidden {
		t.Errorf("viewer mutation got %d, want 403", rec.Code)
	}
}

func TestEditorCanMutate(t *testing.T) {
	s, fx := testServer(t)
	c := newClient(t, s)
	c.login("editor", "password-1234")
	rec := c.do("PUT", "/api/xdp/config", xdp.Config{Enforce: true, SynRate: 20})
	if rec.Code != http.StatusOK {
		t.Fatalf("editor mutation got %d: %s", rec.Code, rec.Body)
	}
	if !fx.cfg.Enforce {
		t.Error("config change did not reach the filter")
	}
}

func TestConfigUpdateKeepsSamplerFields(t *testing.T) {
	s, fx := testServer(t)
	fx.cfg = xdp.Config{SamplePasses: true, SampleEvery: 8}
	c := newClient(t, s)
	c.login("editor", "password-1234")
	rec := c.do("PUT", "/api/xdp/config", xdp.Config{Enforce: true, SampleEvery: 100})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d: %s", rec.Code, rec.Body)
	}
	if !fx.cfg.Enforce || !fx.cfg.SamplePasses || fx.cfg.SampleEvery != 8 {
		t.Errorf("sampler fields not preserved: %+v", fx.cfg)
	}
}

func TestConfigUpdateChangesOnlySentFields(t *testing.T) {
	s, fx := testServer(t)
	fx.cfg = xdp.Config{Enforce: true, SynRate: 5}
	c := newClient(t, s)
	c.login("editor", "password-1234")
	rec := c.do("PUT", "/api/xdp/config", map[string]any{"synRate": 20})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d: %s", rec.Code, rec.Body)
	}
	if !fx.cfg.Enforce || fx.cfg.SynRate != 20 {
		t.Errorf("partial update clobbered other fields: %+v", fx.cfg)
	}
	if rec := c.do("PUT", "/api/xdp/config", map[string]any{"bogus": 1}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field accepted: %d", rec.Code)
	}
}

func TestMutationRequiresCSRF(t *testing.T) {
	// The cookie alone must not authorise a state change; without the CSRF
	// header a cross-site request would otherwise succeed.
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("editor", "password-1234")
	c.csrf = "" // drop the token, keep the cookie
	rec := c.do("PUT", "/api/xdp/config", xdp.Config{Enforce: true})
	if rec.Code != http.StatusForbidden {
		t.Errorf("mutation without CSRF token got %d, want 403", rec.Code)
	}
}

func TestBlockAndUnblockRoundTrip(t *testing.T) {
	s, fx := testServer(t)
	c := newClient(t, s)
	c.login("editor", "password-1234")

	if rec := c.do("POST", "/api/xdp/blocklist", blockRequest{Prefix: "1.2.3.4", TTL: "1h"}); rec.Code != http.StatusCreated {
		t.Fatalf("block got %d: %s", rec.Code, rec.Body)
	}
	if !fx.blocked["1.2.3.4/32"] {
		t.Error("prefix was not blocked in the filter")
	}
	// The prefix goes in the path, URL-escaped.
	if rec := c.do("DELETE", "/api/xdp/blocklist/1.2.3.4%2F32", nil); rec.Code != http.StatusOK {
		t.Fatalf("unblock got %d: %s", rec.Code, rec.Body)
	}
	if fx.blocked["1.2.3.4/32"] {
		t.Error("prefix was not unblocked")
	}
}

func TestSelfBlockGuardIsNotHere(t *testing.T) {
	// A malformed prefix is a 400, not a 500 — bad input must never crash a
	// handler.
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("editor", "password-1234")
	rec := c.do("POST", "/api/xdp/blocklist", blockRequest{Prefix: "not-an-ip"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad prefix got %d, want 400", rec.Code)
	}
}

func TestAuditRecordsMutations(t *testing.T) {
	// Every write must leave an audit trail — the whole point of the log.
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	c.do("PUT", "/api/xdp/config", xdp.Config{Enforce: true})

	rec := c.do("GET", "/api/audit", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit read got %d", rec.Code)
	}
	var events []auth.Event
	_ = json.Unmarshal(rec.Body.Bytes(), &events)
	found := false
	for _, e := range events {
		if e.Action == "xdp-config" && e.User == "admin" && e.Outcome == "ok" {
			found = true
		}
	}
	if !found {
		t.Errorf("config change was not audited; events: %+v", events)
	}
}

func TestAuditIsAdminOnly(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("editor", "password-1234")
	if rec := c.do("GET", "/api/audit", nil); rec.Code != http.StatusForbidden {
		t.Errorf("editor reading audit got %d, want 403", rec.Code)
	}
}

func TestLogoutEndsSession(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("viewer", "password-1234")
	if rec := c.do("POST", "/api/logout", nil); rec.Code != http.StatusOK {
		t.Fatalf("logout got %d", rec.Code)
	}
	// After logout the (now-cleared) cookie must no longer grant access. The
	// jar still holds the original cookie, but the server destroyed the session.
	if rec := c.do("GET", "/api/xdp/status", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("access after logout got %d, want 401", rec.Code)
	}
}

func TestMissingSubsystemReturns503(t *testing.T) {
	// With no WG service wired in, its endpoint degrades to 503 rather than
	// panicking — the control plane still serves everything else.
	users, _ := auth.LoadUserStore(filepath.Join(t.TempDir(), "u.json"))
	h, _ := auth.HashPassword("password-1234")
	_ = users.Put(auth.User{Username: "admin", Role: auth.RoleAdmin, PasswordHash: h})
	s := NewServer(Options{Auth: &auth.Authenticator{
		Provider: auth.ProviderLocal, Users: users, Sessions: auth.NewSessionStore(auth.SessionConfig{}),
	}})
	c := newClient(t, s)
	c.login("admin", "password-1234")
	if rec := c.do("GET", "/api/wg/devices", nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("missing WG subsystem got %d, want 503", rec.Code)
	}
}
