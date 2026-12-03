package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestUserManagementIsAdminOnly(t *testing.T) {
	s, _ := testServer(t)
	for _, role := range []string{"viewer", "editor"} {
		c := newClient(t, s)
		c.login(role, "password-1234")
		if rec := c.do("GET", "/api/users", nil); rec.Code != http.StatusForbidden {
			t.Fatalf("%s should not list users, got %d", role, rec.Code)
		}
		if rec := c.do("POST", "/api/users", map[string]any{"username": "x", "role": "viewer"}); rec.Code != http.StatusForbidden {
			t.Fatalf("%s should not create users, got %d", role, rec.Code)
		}
	}
}

func TestCreateUserGeneratesOneTimePassword(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")

	rec := c.do("POST", "/api/users", map[string]any{"username": "alice", "role": "editor"})
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp createUserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.OneTimePassword == "" {
		t.Fatal("expected a generated one-time password")
	}
	if !resp.User.MustChangePassword {
		t.Fatal("a generated-password account must require a change on first login")
	}
	if len(resp.OneTimePassword) < 12 {
		t.Fatalf("one-time password too short: %q", resp.OneTimePassword)
	}
}

func TestCreateServiceAccountUsesFixedPassword(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")

	rec := c.do("POST", "/api/users", map[string]any{
		"username": "mcp-bot", "role": "viewer", "password": "bot-secret-123", "service": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp createUserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.OneTimePassword != "" {
		t.Fatal("a service account with an explicit password must not return one")
	}
	if resp.User.MustChangePassword {
		t.Fatal("a service account must NOT force a password change")
	}
	// And it can actually log in with that password immediately.
	if rec := newClient(t, s).login("mcp-bot", "bot-secret-123"); rec.Code != http.StatusOK {
		t.Fatalf("service account could not log in: %d", rec.Code)
	}
}

func TestShortServicePasswordRejected(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	rec := c.do("POST", "/api/users", map[string]any{"username": "x", "role": "viewer", "password": "short"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short password should be rejected, got %d", rec.Code)
	}
}

func TestCannotDeleteSelf(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	if rec := c.do("DELETE", "/api/users/admin", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("deleting self should be forbidden, got %d", rec.Code)
	}
}

func TestCannotDemoteLastAdmin(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	// admin is the only admin in the seed; demoting via another admin would be
	// needed, but here demoting self is separately blocked, so add a second
	// admin, then demoting the *other* one is fine, and the last is protected.
	if rec := c.do("POST", "/api/users", map[string]any{"username": "admin2", "role": "admin", "password": "another-admin-1"}); rec.Code != http.StatusOK {
		t.Fatalf("could not add second admin: %d %s", rec.Code, rec.Body.String())
	}
	// Demote admin2 → ok (admin still there).
	if rec := c.do("PATCH", "/api/users/admin2", map[string]any{"role": "viewer"}); rec.Code != http.StatusOK {
		t.Fatalf("demoting a non-last admin should work, got %d %s", rec.Code, rec.Body.String())
	}
	// Now admin is again the last admin; disabling it must be refused.
	if rec := c.do("PATCH", "/api/users/admin", map[string]any{"disabled": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("disabling the last admin (self) should be forbidden, got %d", rec.Code)
	}
}

func TestServiceAccountCannotChangeOwnPassword(t *testing.T) {
	s, _ := testServer(t)
	admin := newClient(t, s)
	admin.login("admin", "password-1234")
	// Create a service account with a fixed password.
	if rec := admin.do("POST", "/api/users", map[string]any{
		"username": "svc", "role": "editor", "password": "service-secret-1", "service": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("create service failed: %d %s", rec.Code, rec.Body.String())
	}
	// The service account logs in and tries to change its own password → refused.
	svc := newClient(t, s)
	svc.login("svc", "service-secret-1")
	rec := svc.do("POST", "/api/me/password", map[string]any{"current": "service-secret-1", "new": "new-secret-9999"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("service account changing its own password should be forbidden, got %d %s", rec.Code, rec.Body.String())
	}
	// An admin can still rotate it, and it stays a service account (no forced change).
	rec = admin.do("PATCH", "/api/users/svc", map[string]any{"password": "rotated-secret-1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin rotate failed: %d %s", rec.Code, rec.Body.String())
	}
	var uv userView
	_ = json.Unmarshal(rec.Body.Bytes(), &uv)
	if uv.MustChangePassword {
		t.Fatal("rotating a service account's password must not force a change")
	}
	if rec := newClient(t, s).login("svc", "rotated-secret-1"); rec.Code != http.StatusOK {
		t.Fatalf("service account could not log in after rotation: %d", rec.Code)
	}
}

func TestToggleServiceClearsForcedChange(t *testing.T) {
	s, _ := testServer(t)
	admin := newClient(t, s)
	admin.login("admin", "password-1234")
	// A normal account created with a generated password has mustChange=true.
	rec := admin.do("POST", "/api/users", map[string]any{"username": "person", "role": "viewer"})
	var created createUserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if !created.User.MustChangePassword {
		t.Fatal("precondition: generated-password account should force a change")
	}
	// Marking it a service account clears the forced change.
	rec = admin.do("PATCH", "/api/users/person", map[string]any{"service": true})
	var uv userView
	_ = json.Unmarshal(rec.Body.Bytes(), &uv)
	if !uv.Service || uv.MustChangePassword {
		t.Fatalf("toggling service should set service and clear forced change, got %+v", uv)
	}
}

func TestResetPasswordForcesChange(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	c.login("admin", "password-1234")
	rec := c.do("PATCH", "/api/users/viewer", map[string]any{"password": "reset-by-admin-1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("password reset failed: %d %s", rec.Code, rec.Body.String())
	}
	var uv userView
	_ = json.Unmarshal(rec.Body.Bytes(), &uv)
	if !uv.MustChangePassword {
		t.Fatal("an admin password reset for another user must force a change")
	}
}
