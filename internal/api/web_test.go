package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/apply"
	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/registry"
)

type fakeWeb struct {
	fail  bool
	calls int
	last  registry.Node
}

func (f *fakeWeb) ApplyWeb(n registry.Node) (apply.Result, error) {
	f.calls++
	f.last = n
	if f.fail {
		return apply.Result{}, errors.New("caddy refused the config")
	}
	return apply.Result{}, nil
}

func webServer(t *testing.T) (*client, *fakeRegistry, *fakeWeb, string) {
	s, _ := testServer(t)
	reg := &fakeRegistry{node: registry.Node{WAN: "eth0", Management: firewall.Management{SSHPorts: []uint16{22}}}}
	fw := &fakeWeb{}
	s.registry, s.web = reg, fw
	s.webSecrets = filepath.Join(t.TempDir(), "web-secrets.json")
	c := newClient(t, s)
	c.login("admin", "password-1234")
	return c, reg, fw, s.webSecrets
}

func strp(s string) *string { return &s }

func TestWebSecretsAreWriteOnly(t *testing.T) {
	c, reg, _, secPath := webServer(t)
	body := webUpdate{
		Settings: registry.Web{
			Domain: "edge.example.net",
			ACME:   registry.ACME{Email: "ops@example.net", CA: "zerossl", EABKeyID: "kid"},
			DNS:    []registry.DNSProvider{{Name: "cf", Provider: "cloudflare"}},
		},
		EABMACKey: strp("eab-secret"),
		DNS:       map[string]map[string]*string{"cf": {"api_token": strp("cf-secret")}},
	}
	rec := c.do("PUT", "/api/web", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	for _, leak := range []string{"eab-secret", "cf-secret"} {
		if strings.Contains(rec.Body.String(), leak) || strings.Contains(c.do("GET", "/api/web", nil).Body.String(), leak) {
			t.Fatalf("%s leaked", leak)
		}
	}
	var v webView
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if !v.EABMACKeySet || !v.DNSSecretSet["cf"]["api_token"] || reg.node.Web.Domain != "edge.example.net" {
		t.Fatalf("view: %+v", v)
	}

	// A save without secrets keeps them; an empty one clears.
	body.EABMACKey, body.DNS = nil, nil
	c.do("PUT", "/api/web", body)
	sec, _ := registry.LoadWebSecrets(secPath)
	if sec.EABMACKey != "eab-secret" || sec.DNS["cf"]["api_token"] != "cf-secret" {
		t.Fatalf("secrets not kept: %+v", sec)
	}
	body.EABMACKey = strp("")
	body.Settings.DNS = nil // removing the provider drops its values
	c.do("PUT", "/api/web", body)
	sec, _ = registry.LoadWebSecrets(secPath)
	if sec.EABMACKey != "" || sec.DNS["cf"] != nil {
		t.Fatalf("secrets not cleared: %+v", sec)
	}
}

func TestWebRefusedByCaddyRollsBack(t *testing.T) {
	c, reg, fw, secPath := webServer(t)
	c.do("PUT", "/api/web", webUpdate{Settings: registry.Web{Domain: "old.example.net"}, EABMACKey: strp("old")})
	fw.fail = true
	rec := c.do("PUT", "/api/web", webUpdate{Settings: registry.Web{Domain: "new.example.net"}, EABMACKey: strp("new")})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "caddy refused") {
		t.Fatalf("refused apply: %d %s", rec.Code, rec.Body)
	}
	sec, _ := registry.LoadWebSecrets(secPath)
	if reg.node.Web.Domain != "old.example.net" || sec.EABMACKey != "old" {
		t.Fatalf("not rolled back: %q %q", reg.node.Web.Domain, sec.EABMACKey)
	}
}

func TestWebCertificateLifecycle(t *testing.T) {
	c, reg, _, secPath := webServer(t)
	chain, key, err := registry.SelfSigned("shop.example.net")
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := registry.SelfSigned("other.example.net")
	if rec := c.do("POST", "/api/web/certificates", certUpload{Name: "shop", Chain: other, Key: key}); rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched key accepted: %d", rec.Code)
	}
	rec := c.do("POST", "/api/web/certificates", certUpload{Name: "shop", Chain: chain, Key: key})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	if len(reg.node.Web.Certificates) != 1 || reg.node.Web.Certificates[0].Names[0] != "shop.example.net" {
		t.Fatalf("certificate not stored: %+v", reg.node.Web.Certificates)
	}
	// In use by the dashboard: deleting it must fail validation.
	c.do("PUT", "/api/web", webUpdate{Settings: registry.Web{Domain: "shop.example.net"}})
	reg.node.Web.TLS.Mode, reg.node.Web.TLS.Certificate = "certificate", "shop"
	if rec := c.do("DELETE", "/api/web/certificates/shop", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("certificate in use deleted: %d", rec.Code)
	}
	reg.node.Web.TLS.Mode, reg.node.Web.TLS.Certificate = "", ""
	if rec := c.do("DELETE", "/api/web/certificates/shop", nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	sec, _ := registry.LoadWebSecrets(secPath)
	if len(reg.node.Web.Certificates) != 0 || sec.Keys["shop"] != "" {
		t.Fatal("certificate or key kept after delete")
	}
}

func TestWebSettingsAreAdminOnly(t *testing.T) {
	c, _, fw, _ := webServer(t)
	editor := &client{t: t, h: c.h}
	editor.login("editor", "password-1234")
	if rec := editor.do("GET", "/api/web", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("editor read web settings: %d", rec.Code)
	}
	if rec := editor.do("PUT", "/api/web", webUpdate{}); rec.Code != http.StatusForbidden || fw.calls != 0 {
		t.Fatalf("editor changed web settings: %d", rec.Code)
	}
}

func TestCaddyAskAllowsIPsOnly(t *testing.T) {
	s, _ := testServer(t)
	c := newClient(t, s)
	for host, want := range map[string]int{"203.0.113.5": 200, "2001:db8::1": 200, "evil.example": 403, "fe80::1%eth0": 403, "": 403} {
		if rec := c.do("GET", "/api/caddy/ask?domain="+url.QueryEscape(host), nil); rec.Code != want {
			t.Errorf("%q: %d, want %d", host, rec.Code, want)
		}
	}
}

func TestWebCertificateReplacementPersists(t *testing.T) {
	s, _ := testServer(t)
	path := filepath.Join(t.TempDir(), "node.json")
	store, err := registry.LoadNodeStore(path, registry.Node{WAN: "eth0", Management: firewall.Management{SSHPorts: []uint16{22}}})
	if err != nil {
		t.Fatal(err)
	}
	s.registry, s.web = store, &fakeWeb{}
	s.webSecrets = filepath.Join(t.TempDir(), "web-secrets.json")
	c := newClient(t, s)
	c.login("admin", "password-1234")
	first, k1, _ := registry.SelfSigned("shop.example.net")
	second, k2, _ := registry.SelfSigned("shop.example.net", "www.shop.example.net")
	c.do("POST", "/api/web/certificates", certUpload{Name: "shop", Chain: first, Key: k1})
	if rec := c.do("POST", "/api/web/certificates", certUpload{Name: "shop", Chain: second, Key: k2}); rec.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body)
	}
	reloaded, err := registry.LoadNodeStore(path, registry.Node{})
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Node().Web.Certificates; len(got) != 1 || len(got[0].Names) != 2 {
		t.Fatalf("replacement not persisted: %+v", got)
	}
}
