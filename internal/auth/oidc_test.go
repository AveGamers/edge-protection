package auth

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoleForGroupsHighestWins(t *testing.T) {
	cfg := OIDCConfig{
		RoleMappings: []RoleMapping{
			{Group: "staff", Role: RoleViewer},
			{Group: "ops", Role: RoleEditor},
			{Group: "admins", Role: RoleAdmin},
		},
		DefaultRole: RoleViewer,
	}
	// Multiple matches → highest role.
	if r, ok := cfg.RoleForGroups([]string{"staff", "admins"}); !ok || r != RoleAdmin {
		t.Fatalf("expected admin, got %q ok=%v", r, ok)
	}
	if r, ok := cfg.RoleForGroups([]string{"staff", "ops"}); !ok || r != RoleEditor {
		t.Fatalf("expected editor, got %q ok=%v", r, ok)
	}
	// No match → default.
	if r, ok := cfg.RoleForGroups([]string{"random"}); !ok || r != RoleViewer {
		t.Fatalf("expected default viewer, got %q ok=%v", r, ok)
	}
}

func TestRoleForGroupsNoDefaultDeniesAccess(t *testing.T) {
	cfg := OIDCConfig{
		RoleMappings: []RoleMapping{{Group: "admins", Role: RoleAdmin}},
		// no DefaultRole
	}
	if _, ok := cfg.RoleForGroups([]string{"nobody"}); ok {
		t.Fatal("a user matching no mapping and no default must be denied")
	}
	if r, ok := cfg.RoleForGroups([]string{"admins"}); !ok || r != RoleAdmin {
		t.Fatalf("a matching user must still be granted, got %q ok=%v", r, ok)
	}
}

func TestOIDCUsernameResolution(t *testing.T) {
	claims := &OIDCClaims{Subject: "sub-1", Email: "a@b.c", EmailVerified: true, PreferredUsername: "alice"}
	if u := (OIDCConfig{}).Username(claims); u != "alice" {
		t.Fatalf("default should prefer preferred_username, got %q", u)
	}
	if u := (OIDCConfig{UsernameClaim: "email"}).Username(claims); u != "a@b.c" {
		t.Fatalf("email claim, got %q", u)
	}
	if u := (OIDCConfig{UsernameClaim: "sub"}).Username(claims); u != "sub-1" {
		t.Fatalf("sub claim, got %q", u)
	}
	// An unverified address must never become the account name.
	unverified := &OIDCClaims{Subject: "sub-2", Email: "victim@b.c"}
	if u := (OIDCConfig{UsernameClaim: "email"}).Username(unverified); u != "sub-2" {
		t.Fatalf("unverified email must fall back to sub, got %q", u)
	}
	// Falls back to sub when nothing better exists.
	if u := (OIDCConfig{}).Username(&OIDCClaims{Subject: "only-sub"}); u != "only-sub" {
		t.Fatalf("fallback to sub, got %q", u)
	}
}

func TestOIDCValidate(t *testing.T) {
	// Disabled configs need not be complete.
	if err := (OIDCConfig{Enabled: false}).Validate(); err != nil {
		t.Fatalf("disabled config should validate, got %v", err)
	}
	// Enabled but missing essentials fails.
	if err := (OIDCConfig{Enabled: true}).Validate(); err == nil {
		t.Fatal("enabled config without issuer/client should fail")
	}
	good := OIDCConfig{
		Enabled: true, Issuer: "https://id.x", ClientID: "c",
		RedirectURL: "https://e/cb", AutoProvision: true, DefaultRole: RoleViewer,
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	// Bad role in a mapping is rejected.
	bad := good
	bad.RoleMappings = []RoleMapping{{Group: "g", Role: Role("wizard")}}
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid mapping role should fail validation")
	}
}

func TestOIDCStoreKeepsSecretOnEdit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oidc.json")
	s, err := LoadOIDCStore(path)
	if err != nil {
		t.Fatal(err)
	}
	base := OIDCConfig{
		Enabled: true, Issuer: "https://id.x", ClientID: "c", ClientSecret: "topsecret",
		RedirectURL: "https://e/cb", AutoProvision: true, DefaultRole: RoleViewer,
	}
	if err := s.Save(base); err != nil {
		t.Fatal(err)
	}
	// Redacted view never exposes the secret.
	if s.Redacted().ClientSecret != "" {
		t.Fatal("redacted config must not carry the secret")
	}
	// Editing without a secret keeps the stored one.
	edit := base
	edit.ClientSecret = ""
	edit.ButtonLabel = "Login"
	if err := s.Save(edit); err != nil {
		t.Fatal(err)
	}
	if s.Config().ClientSecret != "topsecret" {
		t.Fatal("editing without a new secret must keep the old one")
	}
	// Reload from disk and confirm persistence.
	s2, err := LoadOIDCStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Config().ClientSecret != "topsecret" || s2.Config().ButtonLabel != "Login" {
		t.Fatalf("config did not persist: %+v", s2.Config())
	}
}

func TestEmailModeNeverFallsBackToPreferredUsername(t *testing.T) {
	cl := &OIDCClaims{Subject: "sub-9", Email: "boss@example.com", PreferredUsername: "boss@example.com"}
	if u := (OIDCConfig{UsernameClaim: "email"}).Username(cl); u != "sub-9" {
		t.Fatalf("unverified email in email mode must yield the subject, got %q", u)
	}
}

func TestOIDCConfigKeepsExplicitStrictValuesInJSON(t *testing.T) {
	b, err := json.Marshal(OIDCConfig{AutoProvision: false, DefaultRole: ""})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"autoProvision":false`, `"defaultRole":""`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s missing from %s: the UI would replace it with its permissive default", want, b)
		}
	}
}
