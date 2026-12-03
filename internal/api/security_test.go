package api

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/auth"
	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/pquerna/otp/totp"
)

func TestDemotionTakesEffectOnNextRequest(t *testing.T) {
	s, _ := testServer(t)
	victim := newClient(t, s)
	victim.login("editor", "password-1234")
	u, _ := s.auth.Users.Get("editor")
	u.Role = auth.RoleViewer
	_ = s.auth.Users.Put(u)

	if rec := victim.do("POST", "/api/xdp/blocklist", blockRequest{Prefix: "203.0.113.9"}); rec.Code != http.StatusForbidden {
		t.Fatalf("demoted user kept editor rights: %d", rec.Code)
	}
}

func TestDisabledUserLosesSessionImmediately(t *testing.T) {
	s, _ := testServer(t)
	victim := newClient(t, s)
	victim.login("viewer", "password-1234")
	admin := newClient(t, s)
	admin.login("admin", "password-1234")
	if rec := admin.do("PATCH", "/api/users/viewer", map[string]bool{"disabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if rec := victim.do("GET", "/api/xdp/status", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user still authenticated: %d", rec.Code)
	}
}

func TestMustChangePasswordIsEnforcedServerSide(t *testing.T) {
	s, _ := testServer(t)
	u, _ := s.auth.Users.Get("viewer")
	u.MustChangePassword = true
	_ = s.auth.Users.Put(u)

	c := newClient(t, s)
	if rec := c.login("viewer", "password-1234"); rec.Code != http.StatusOK {
		t.Fatalf("login: %d", rec.Code)
	}
	if rec := c.do("GET", "/api/xdp/status", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("API reachable before forced password change: %d", rec.Code)
	}
	if rec := c.do("GET", "/api/me", nil); rec.Code != http.StatusOK {
		t.Fatalf("/api/me must stay reachable: %d", rec.Code)
	}
	if rec := c.do("POST", "/api/me/password", changePasswordRequest{Current: "password-1234", New: "a-new-password-5678"}); rec.Code != http.StatusOK {
		t.Fatalf("password change must stay reachable: %d %s", rec.Code, rec.Body)
	}
}

func TestFailedLoginsAreThrottled(t *testing.T) {
	s, _ := testServer(t)
	s.logins = newLoginLimiter(3, time.Hour)
	c := newClient(t, s)
	for range 3 {
		if rec := c.login("admin", "wrong-password"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("want 401, got %d", rec.Code)
		}
	}
	if rec := c.login("admin", "password-1234"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct password after too many failures must be throttled, got %d", rec.Code)
	}
}

func TestSafeReturn(t *testing.T) {
	cases := map[string]string{
		"":                 "/",
		"/services":        "/services",
		"//evil.example":   "/",
		"/\\evil.example":  "/",
		"https://evil.com": "/",
		"/ok\r\nX: y":      "/",
		"/a/..\\evil.com":  "/",
		"/x/../\\evil":     "/",
		"/ok\x00":          "/",
		"/a/b?c=d":         "/a/b?c=d",
	}
	for in, want := range cases {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientIPTrustsForwardedOnlyFromLoopback(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.5:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.1")
	if got := clientIP(r); got != "198.51.100.5" {
		t.Errorf("forwarded header from a remote peer must be ignored, got %s", got)
	}
	r.RemoteAddr = "127.0.0.1:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.1, 192.0.2.44")
	if got := clientIP(r); got != "192.0.2.44" {
		t.Errorf("want the last hop from the local proxy, got %s", got)
	}
}

func TestManualBlockRefusals(t *testing.T) {
	s, fx := testServer(t)
	s.neverBlock = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} }
	c := newClient(t, s)
	c.login("editor", "password-1234")

	for _, p := range []string{"0.0.0.0/0", "198.51.100.7", "192.0.2.1", "::/0"} {
		if rec := c.do("POST", "/api/xdp/blocklist", blockRequest{Prefix: p}); rec.Code != http.StatusBadRequest {
			t.Errorf("block %s: want 400, got %d", p, rec.Code)
		}
	}
	if rec := c.do("POST", "/api/xdp/blocklist", blockRequest{Prefix: "203.0.113.9", TTL: "-1h"}); rec.Code != http.StatusBadRequest {
		t.Errorf("negative ttl: want 400, got %d", rec.Code)
	}
	if rec := c.do("POST", "/api/xdp/blocklist", blockRequest{Prefix: "::ffff:203.0.113.9"}); rec.Code != http.StatusCreated {
		t.Fatalf("mapped address: want 201, got %d %s", rec.Code, rec.Body)
	}
	if !fx.blocked["203.0.113.9/32"] {
		t.Error("an IPv4-mapped address must be blocked as IPv4")
	}
}

type fakeRegistry struct {
	node registry.Node
	hist []registry.Snapshot
}

func (f *fakeRegistry) Node() registry.Node { return f.node }
func (f *fakeRegistry) UpdateIf(change func(registry.Node) (registry.Node, error)) (registry.Node, error) {
	n, err := change(f.node)
	if err != nil {
		return registry.Node{}, err
	}
	if err := n.Validate(); err != nil {
		return registry.Node{}, err
	}
	f.node = n
	return n, nil
}
func (f *fakeRegistry) History() []registry.Snapshot { return f.hist }
func (f *fakeRegistry) RollbackIf(id string, allow func(cur, target registry.Node) error) error {
	for _, h := range f.hist {
		if h.ID == id {
			if allow != nil {
				if err := allow(f.node, h.Node); err != nil {
					return err
				}
			}
			f.node = h.Node
			return nil
		}
	}
	return nil
}

func TestEditorCannotChangeNodeSettings(t *testing.T) {
	s, _ := testServer(t)
	base := registry.Node{WAN: "eth0", Management: firewall.Management{SSHPorts: []uint16{22}}}
	s.registry = &fakeRegistry{node: base}

	editor := newClient(t, s)
	editor.login("editor", "password-1234")
	changed := base
	changed.Management.AdminSources = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	reg := s.registry.(*fakeRegistry)
	// The services endpoint takes only the service list.
	if rec := editor.do("PUT", "/api/services", changed); rec.Code != http.StatusOK {
		t.Fatalf("editor must still save services: %d %s", rec.Code, rec.Body)
	}
	if len(reg.node.Management.AdminSources) != 0 {
		t.Fatal("services endpoint changed management access")
	}
	if rec := editor.do("PUT", "/api/node", changed); rec.Code != http.StatusForbidden {
		t.Fatalf("editor changed node settings: %d %s", rec.Code, rec.Body)
	}

	admin := newClient(t, s)
	admin.login("admin", "password-1234")
	if rec := admin.do("PUT", "/api/node", changed); rec.Code != http.StatusOK {
		t.Fatalf("admin must change node settings: %d %s", rec.Code, rec.Body)
	}
	if len(reg.node.Management.AdminSources) != 1 {
		t.Fatal("node settings not saved")
	}
}

func TestInterfaceNamesAreValidated(t *testing.T) {
	s, _ := testServer(t)
	s.registry = &fakeRegistry{}
	admin := newClient(t, s)
	admin.login("admin", "password-1234")
	bad := registry.Node{WAN: "eth0\" accept\n", Management: firewall.Management{SSHPorts: []uint16{22}}}
	if rec := admin.do("PUT", "/api/node", bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("injected interface name accepted: %d", rec.Code)
	}
}

func TestEditorRollbackUsesRealSnapshot(t *testing.T) {
	s, _ := testServer(t)
	base := registry.Node{WAN: "eth0", Management: firewall.Management{SSHPorts: []uint16{22}}}
	wide := base
	wide.Management.AdminSources = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	s.registry = &fakeRegistry{node: base, hist: []registry.Snapshot{
		{ID: "same", Node: base},
		{ID: "wide", Node: wide},
	}}
	editor := newClient(t, s)
	editor.login("editor", "password-1234")
	if rec := editor.do("POST", "/api/services/rollback", rollbackRequest{ID: "same"}); rec.Code != http.StatusOK {
		t.Fatalf("service-only rollback must be allowed for editors: %d %s", rec.Code, rec.Body)
	}
	if rec := editor.do("POST", "/api/services/rollback", rollbackRequest{ID: "wide"}); rec.Code != http.StatusForbidden {
		t.Fatalf("rollback changing node settings must be refused for editors: %d", rec.Code)
	}
}

func TestSuccessOnOneAccountDoesNotResetSourceBudget(t *testing.T) {
	s, _ := testServer(t)
	s.sourceLimit = newLoginLimiter(3, time.Hour) // failed attempts per source
	c := newClient(t, s)
	c.login("admin", "wrong")
	c.login("admin", "wrong")
	c.login("viewer", "password-1234") // attacker's own valid account
	c.login("admin", "wrong")
	if rec := c.login("admin", "wrong"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a success on another account must not refill the source budget, got %d", rec.Code)
	}
}

func TestServiceCannotReuseManagementPort(t *testing.T) {
	cfg := firewall.Config{
		WAN:        "eth0",
		Management: firewall.Management{SSHPorts: []uint16{22}, AdminSources: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
		LocalTCP:   []firewall.Port{{Number: 22, Label: "sneaky"}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a service on the SSH port must be rejected; it would bypass the admin-source allowlist")
	}
}

func TestAdminCannotResetOwnPasswordWithoutCurrent(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	if rec := c.do("PATCH", "/api/users/admin", map[string]string{"password": "stolen-session-pass"}); rec.Code != http.StatusForbidden {
		t.Fatalf("self reset through the admin endpoint must be refused: %d", rec.Code)
	}
}

func TestFirstTOTPEnrolmentNeedsPassword(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("viewer", "password-1234")
	enroll, _ := auth.GenerateTOTP("viewer")
	code, _ := totp.GenerateCode(enroll.Secret, time.Now())
	if rec := c.do("POST", "/api/me/totp/confirm", totpConfirmRequest{Secret: enroll.Secret, Code: code}); rec.Code != http.StatusForbidden {
		t.Fatalf("enrolment without the password must be refused: %d", rec.Code)
	}
	if u, _ := s.auth.Users.Get("viewer"); u.HasTOTP() {
		t.Fatal("no factor may be stored after a refused enrolment")
	}
	rec := c.do("POST", "/api/me/totp/confirm", totpConfirmRequest{Secret: enroll.Secret, Code: code, Password: "password-1234"})
	if rec.Code != http.StatusOK {
		t.Fatalf("enrolment with the password: %d %s", rec.Code, rec.Body)
	}
	if r := c.do("GET", "/api/me", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("sessions from before the factor existed must end: %d", r.Code)
	}
}

func TestRevokedAdminCannotCommitPendingChange(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	s.auth.Sessions.DestroyUser("admin") // revoked while the request is in flight
	if rec := c.do("PATCH", "/api/users/editor", map[string]string{"role": "viewer"}); rec.Code == http.StatusOK {
		t.Fatal("a revoked session must not commit a user change")
	}
}

func TestRevokedAdminCannotCreateUser(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	s.auth.Sessions.DestroyUser("admin")
	if rec := c.do("POST", "/api/users", map[string]string{"username": "backdoor", "role": "admin"}); rec.Code == http.StatusOK {
		t.Fatal("a revoked session must not create accounts")
	}
	if _, ok := s.auth.Users.Get("backdoor"); ok {
		t.Fatal("no account may be created")
	}
}
