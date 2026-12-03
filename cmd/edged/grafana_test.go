package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/api"
	"github.com/AveGamers/edge-protection/internal/auth"
)

func TestGrafanaProxyForwardsOnlyResolvedIdentity(t *testing.T) {
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer upstream.Close()

	users, _ := auth.LoadUserStore(filepath.Join(t.TempDir(), "users.json"))
	u, err := users.Create(auth.User{Username: "viewer", Role: auth.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	authn := &auth.Authenticator{Users: users, Sessions: auth.NewSessionStore(auth.SessionConfig{})}
	token, _ := authn.IssueSession(u)

	h, err := grafanaProxy(upstream.URL, authn)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/grafana/api/user", nil)
	req.AddCookie(&http.Cookie{Name: api.SessionCookieName, Value: token})
	req.Header.Set("Authorization", "Basic YWRtaW46YWRtaW4=")
	req.Header.Set("X-WEBAUTH-USER", "admin")
	req.Header.Set("X-Webauth-Groups", "Admins")
	req.Header.Set("Origin", "https://"+req.Host)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if got == nil {
		t.Fatal("request did not reach Grafana")
	}
	if got.Get("Authorization") != "" || got.Get("Cookie") != "" || got.Get("X-WEBAUTH-GROUPS") != "" {
		t.Fatal("browser credentials must not reach Grafana")
	}
	if got.Get("X-WEBAUTH-USER") != grafanaLogin(u.ID) || u.ID == "" || got.Get("X-WEBAUTH-ROLE") != "Viewer" {
		t.Fatalf("wrong identity forwarded: user=%q role=%q", got.Get("X-WEBAUTH-USER"), got.Get("X-WEBAUTH-ROLE"))
	}

	// A sibling host on the same site carries the session but must not get through.
	got = nil
	req.Header.Set("Origin", "https://tenant.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got != nil || rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin request reached Grafana: %d", rec.Code)
	}
}

func TestGrafanaLoginIsOpaque(t *testing.T) {
	for _, name := range []string{"admin", "edge:admin", "admin@localhost", "a:b <admin@localhost>;"} {
		l := grafanaLogin(name)
		if l == name || strings.ContainsAny(l, "@:<>;, ") {
			t.Errorf("grafanaLogin(%q) = %q is not opaque", name, l)
		}
	}
}
