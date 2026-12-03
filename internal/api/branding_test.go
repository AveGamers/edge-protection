package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AveGamers/edge-protection/internal/branding"
)

var testPNG = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82")

func (c *client) raw(method, path string, body []byte) *httptest.ResponseRecorder {
	c.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

func TestBrandingPublicReadAdminWrite(t *testing.T) {
	s, _ := testServer(t)
	store, err := branding.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.branding = store

	anon := newClient(t, s)
	if rec := anon.do("GET", "/api/branding", nil); rec.Code != http.StatusOK {
		t.Fatalf("public branding read got %d", rec.Code)
	}
	if rec := anon.do("PUT", "/api/branding", brandingRequest{Name: "x"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous write got %d, want 401", rec.Code)
	}

	editor := newClient(t, s)
	editor.login("editor", "password-1234")
	if rec := editor.do("PUT", "/api/branding", brandingRequest{Name: "x"}); rec.Code != http.StatusForbidden {
		t.Fatalf("editor write got %d, want 403", rec.Code)
	}

	admin := newClient(t, s)
	admin.login("admin", "password-1234")
	if rec := admin.do("PUT", "/api/branding", brandingRequest{Name: "HolySMP", Accent: "#123456"}); rec.Code != http.StatusOK {
		t.Fatalf("admin write got %d: %s", rec.Code, rec.Body)
	}
	if rec := admin.do("PUT", "/api/branding", brandingRequest{Accent: "red;}"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad accent got %d, want 400", rec.Code)
	}
	if rec := admin.raw("PUT", "/api/branding/logo", []byte("<svg/>")); rec.Code != http.StatusBadRequest {
		t.Fatalf("svg logo got %d, want 400", rec.Code)
	}
	if rec := admin.raw("PUT", "/api/branding/logo", testPNG); rec.Code != http.StatusOK {
		t.Fatalf("png logo got %d: %s", rec.Code, rec.Body)
	}

	var v brandingView
	_ = json.Unmarshal(anon.do("GET", "/api/branding", nil).Body.Bytes(), &v)
	if v.Name != "HolySMP" || v.Accent != "#123456" || v.Logo == "" {
		t.Fatalf("public view wrong: %+v", v)
	}
	rec := anon.do("GET", v.Logo, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("logo served wrong: %d %v", rec.Code, rec.Header())
	}

	if rec := admin.do("DELETE", "/api/branding/logo", nil); rec.Code != http.StatusOK {
		t.Fatalf("logo delete got %d", rec.Code)
	}
	if rec := anon.do("GET", "/api/branding/logo", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted logo got %d, want 404", rec.Code)
	}
}
