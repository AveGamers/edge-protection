package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/AveGamers/edge-protection/internal/api"
	"github.com/AveGamers/edge-protection/internal/auth"
)

// grafanaProxy reverse-proxies Grafana behind the control plane's own login.
//
// This is the single sign-on the plan calls for: a session that is good for
// edged is good for Grafana, with no second password. edged verifies the
// session, then injects the X-WEBAUTH-USER header Grafana's auth-proxy mode
// trusts. Grafana itself never faces the internet and has its own login turned
// off, so the header is the only way in — and only edged can set it.
//
// The role is mapped to a Grafana org role so a viewer here is a viewer there.
func grafanaProxy(upstream string, authn *auth.Authenticator) (http.Handler, error) {
	target, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}
	// Grafana is served under /grafana (root_url + serve_from_sub_path), so the
	// prefix is preserved rather than stripped — Grafana expects to see it.
	// SetURL joins the (path-less) target with the incoming path, keeping the
	// prefix; the outbound Host is set to the backend as Grafana expects.
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			// Only the identity edged resolved may reach Grafana: no browser
			// credentials (Basic auth, Grafana cookies), no client-set headers.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("Cookie")
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ToUpper(k), "X-WEBAUTH-") {
					pr.Out.Header.Del(k)
				}
			}
			if id, ok := pr.In.Context().Value(grafanaIdentityKey{}).(grafanaIdentity); ok {
				pr.Out.Header.Set("X-WEBAUTH-USER", id.user)
				pr.Out.Header.Set("X-WEBAUTH-ROLE", id.role)
				pr.Out.Header.Set("X-WEBAUTH-NAME", id.name)
			}
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Grafana Live accepts any origin (allowed_origins = *, as the dashboard
		// address changes), so only same-origin requests pass: a sibling host on
		// the same site would carry the SameSite=Strict session.
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || u.Host != r.Host {
				http.Error(w, "cross-origin request", http.StatusForbidden)
				return
			}
		}
		c, err := r.Cookie(api.SessionCookieName)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		sess, u, err := authn.ResolveSession(c.Value)
		if err != nil || u.MustChangePassword {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}

		// A reserved namespace keeps edged users apart from Grafana's own
		// accounts (the built-in "admin" in particular), whose server-admin
		// flag the forwarded org role would not override.
		id := grafanaIdentity{user: grafanaLogin(u.ID), role: grafanaRole(sess.Role), name: sess.Username}
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), grafanaIdentityKey{}, id)))
	}), nil
}

// grafanaLogin maps an edged account to an opaque Grafana login. Grafana
// parses the login as a mail address and matches it against existing
// accounts, so a raw username could resolve to one of Grafana's own users
// (the built-in admin). The account ID also changes when an account is
// recreated, so a reused name never inherits Grafana permissions.
func grafanaLogin(accountID string) string {
	sum := sha256.Sum256([]byte(accountID))
	return "edge-" + hex.EncodeToString(sum[:12])
}

type grafanaIdentityKey struct{}

type grafanaIdentity struct{ user, role, name string }

// grafanaRole maps our roles onto Grafana's org roles.
func grafanaRole(r auth.Role) string {
	switch r {
	case auth.RoleAdmin:
		return "Admin"
	case auth.RoleEditor:
		return "Editor"
	default:
		return "Viewer"
	}
}
