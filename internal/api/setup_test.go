package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestSetupWizardPendingUntilDone(t *testing.T) {
	s, _ := testServer(t)
	s.setupPendingFile = filepath.Join(t.TempDir(), "setup-pending")
	if err := os.WriteFile(s.setupPendingFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	admin := newClient(t, s)
	var login meResponse
	_ = json.Unmarshal(admin.login("admin", "password-1234").Body.Bytes(), &login)
	if !login.SetupPending {
		t.Fatal("the login response must carry the pending setup, the SPA routes on it")
	}
	editor := &client{t: t, h: admin.h}
	editor.login("editor", "password-1234")
	pending := func(c *client) bool {
		var m meResponse
		_ = json.Unmarshal(c.do("GET", "/api/me", nil).Body.Bytes(), &m)
		return m.SetupPending
	}
	if !pending(admin) || pending(editor) {
		t.Fatal("only admins are sent to the wizard")
	}
	if rec := editor.do("POST", "/api/setup/done", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("editor ended setup: %d", rec.Code)
	}
	if rec := admin.do("POST", "/api/setup/done", nil); rec.Code != http.StatusOK || pending(admin) {
		t.Fatalf("done: %d", rec.Code)
	}
}
