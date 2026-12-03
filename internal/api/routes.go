package api

import (
	"net/http"

	"github.com/AveGamers/edge-protection/internal/auth"
)

// routes registers every endpoint. Go 1.22's method+pattern routing removes
// the need for a third-party router; the table here is the whole surface of the
// control plane in one place, which is exactly where an auditor wants it.
//
// The guard on each route is deliberate and visible: public, requireAuth (any
// signed-in user), requireRole (a minimum level), or mutate (role + CSRF). A
// missing guard is a bug you can see by reading this file.
func (s *Server) routes() {
	// Public — reachable without a session.
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/version", s.handleVersion)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	// Branding: the login page and favicon need it before anyone signs in.
	s.mux.HandleFunc("GET /api/branding", s.handleBrandingGet)
	s.mux.HandleFunc("GET /api/branding/logo", s.handleBrandingLogo)

	// OIDC login runs alongside local login. Status tells the login page whether
	// to show the button; login and callback are browser redirects, so they are
	// public — the callback is what establishes the session.
	s.mux.HandleFunc("GET /api/auth/oidc/status", s.handleOIDCStatus)
	s.mux.HandleFunc("GET /api/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/auth/oidc/callback", s.handleOIDCCallback)

	// Session — any authenticated user.
	s.mux.HandleFunc("POST /api/logout", s.requireAuth(s.handleLogout))
	s.mux.HandleFunc("GET /api/me", s.requireAuth(s.handleMe))
	// requireAuth must wrap requireCSRF, not the other way round: requireCSRF
	// reads the session that requireAuth attaches, so requireAuth has to run
	// first. Reversed, every password change fails with "not signed in".
	s.mux.HandleFunc("POST /api/me/password", s.requireAuth(s.requireCSRF(s.handleChangePassword)))
	s.mux.HandleFunc("POST /api/me/totp/enroll", s.mutate(auth.RoleViewer, s.handleTOTPEnroll))
	s.mux.HandleFunc("POST /api/me/totp/confirm", s.mutate(auth.RoleViewer, s.handleTOTPConfirm))

	// Read — viewer and up.
	s.mux.HandleFunc("GET /api/xdp/status", s.requireRole(auth.RoleViewer, s.handleXDPStatus))
	s.mux.HandleFunc("GET /api/xdp/blocklist", s.requireRole(auth.RoleViewer, s.handleBlocklistList))
	s.mux.HandleFunc("GET /api/xdp/ports", s.requireRole(auth.RoleViewer, s.handlePorts))
	s.mux.HandleFunc("GET /api/wg/devices", s.requireRole(auth.RoleViewer, s.handleWGDevices))
	// Tunnel config files carry the interface private key AND (via wg-quick)
	// could run commands as root, so the whole surface is admin-only — read
	// included, since reading returns the private key.
	s.mux.HandleFunc("GET /api/wg/configs", s.requireRole(auth.RoleAdmin, s.handleWGConfigList))
	s.mux.HandleFunc("GET /api/wg/configs/{name}", s.requireRole(auth.RoleAdmin, s.handleWGConfigGet))
	s.mux.HandleFunc("GET /api/services", s.requireRole(auth.RoleViewer, s.handleServicesList))
	s.mux.HandleFunc("GET /api/services/rendered", s.requireRole(auth.RoleViewer, s.handleServicesRendered))
	s.mux.HandleFunc("GET /api/services/history", s.requireRole(auth.RoleViewer, s.handleServicesHistory))
	s.mux.HandleFunc("GET /api/players", s.requireRole(auth.RoleViewer, s.handlePlayers))
	s.mux.HandleFunc("GET /api/metrics/range", s.requireRole(auth.RoleViewer, s.handleMetricsRange))
	s.mux.HandleFunc("GET /api/analysis", s.requireRole(auth.RoleViewer, s.handleAnalysis))
	s.mux.HandleFunc("GET /api/sampling", s.requireRole(auth.RoleViewer, s.handleSamplingStatus))
	s.mux.HandleFunc("GET /api/proposals", s.requireRole(auth.RoleViewer, s.handleProposalsList))
	s.mux.HandleFunc("GET /api/alerts", s.requireRole(auth.RoleAdmin, s.handleAlertsGet))
	s.mux.HandleFunc("GET /api/audit", s.requireRole(auth.RoleAdmin, s.handleAudit))
	s.mux.HandleFunc("GET /api/system/units", s.requireRole(auth.RoleAdmin, s.handleSystemUnits))
	s.mux.HandleFunc("GET /api/system/units/{unit}/logs", s.requireRole(auth.RoleAdmin, s.handleSystemLogs))
	s.mux.HandleFunc("GET /api/system/update", s.requireRole(auth.RoleAdmin, s.handleSystemUpdateCheck))
	s.mux.HandleFunc("GET /api/web", s.requireRole(auth.RoleAdmin, s.handleWebGet))
	// Caddy's on-demand permission check; unauthenticated, it answers only
	// whether a name is an IP address.
	s.mux.HandleFunc("GET /api/caddy/ask", handleCaddyAsk)

	// Write — editor and up, CSRF required.
	s.mux.HandleFunc("PUT /api/xdp/config", s.mutate(auth.RoleEditor, s.handleXDPConfig))
	s.mux.HandleFunc("POST /api/xdp/blocklist", s.mutate(auth.RoleEditor, s.handleBlock))
	s.mux.HandleFunc("DELETE /api/xdp/blocklist/{prefix}", s.mutate(auth.RoleEditor, s.handleUnblock))
	s.mux.HandleFunc("PUT /api/services", s.mutate(auth.RoleEditor, s.handleServicesUpdate))
	s.mux.HandleFunc("PUT /api/node", s.mutate(auth.RoleAdmin, s.handleNodeUpdate))
	s.mux.HandleFunc("PUT /api/web", s.mutate(auth.RoleAdmin, s.handleWebUpdate))
	s.mux.HandleFunc("POST /api/web/certificates", s.mutate(auth.RoleAdmin, s.handleWebCertUpload))
	s.mux.HandleFunc("DELETE /api/web/certificates/{name}", s.mutate(auth.RoleAdmin, s.handleWebCertDelete))
	// Validate renders + checks without touching anything live (editor);
	// applying restarts data-path services, so it is admin-only.
	s.mux.HandleFunc("POST /api/services/validate", s.mutate(auth.RoleEditor, s.handleServicesValidate))
	s.mux.HandleFunc("POST /api/services/rollback", s.mutate(auth.RoleEditor, s.handleServicesRollback))
	s.mux.HandleFunc("POST /api/services/apply", s.mutate(auth.RoleAdmin, s.handleServicesApply))
	// Firewall apply is commit/confirm: applying arms a rollback watchdog,
	// confirming disarms it and persists. Both admin-only.
	s.mux.HandleFunc("POST /api/services/firewall/apply", s.mutate(auth.RoleAdmin, s.handleFirewallApply))
	s.mux.HandleFunc("POST /api/services/firewall/confirm", s.mutate(auth.RoleAdmin, s.handleFirewallConfirm))
	s.mux.HandleFunc("GET /api/services/firewall/pending", s.requireRole(auth.RoleViewer, s.handleFirewallPending))
	s.mux.HandleFunc("POST /api/wg/configs", s.mutate(auth.RoleAdmin, s.handleWGConfigNew))
	s.mux.HandleFunc("POST /api/wg/backends", s.mutate(auth.RoleAdmin, s.handleWGBackendNew))
	s.mux.HandleFunc("POST /api/setup/done", s.mutate(auth.RoleAdmin, s.handleSetupDone))
	s.mux.HandleFunc("PUT /api/wg/configs/{name}", s.mutate(auth.RoleAdmin, s.handleWGConfigPut))
	s.mux.HandleFunc("DELETE /api/wg/configs/{name}", s.mutate(auth.RoleAdmin, s.handleWGConfigDelete))

	// Proposals — approving one writes a block into the kernel, so editor + CSRF.
	s.mux.HandleFunc("POST /api/proposals/{id}/approve", s.mutate(auth.RoleEditor, s.handleProposalApprove))
	s.mux.HandleFunc("POST /api/proposals/{id}/reject", s.mutate(auth.RoleEditor, s.handleProposalReject))
	s.mux.HandleFunc("POST /api/proposals/{id}/rollback", s.mutate(auth.RoleEditor, s.handleProposalRollback))

	// Deep capture raises sampling load briefly; editor-gated and audited.
	s.mux.HandleFunc("POST /api/sampling/deep-capture", s.mutate(auth.RoleEditor, s.handleSamplingDeep))

	// Alerts config is admin-only, and a mutation.
	s.mux.HandleFunc("PUT /api/alerts", s.mutate(auth.RoleAdmin, s.handleAlertsSet))
	s.mux.HandleFunc("PUT /api/branding", s.mutate(auth.RoleAdmin, s.handleBrandingSet))
	s.mux.HandleFunc("PUT /api/branding/logo", s.mutate(auth.RoleAdmin, s.handleBrandingLogoSet))
	s.mux.HandleFunc("DELETE /api/branding/logo", s.mutate(auth.RoleAdmin, s.handleBrandingLogoDelete))
	s.mux.HandleFunc("POST /api/system/units/{unit}/restart", s.mutate(auth.RoleAdmin, s.handleSystemRestart))
	s.mux.HandleFunc("POST /api/system/update", s.mutate(auth.RoleAdmin, s.handleSystemUpdate))

	// OIDC configuration — admin only. The client secret is write-only.
	s.mux.HandleFunc("GET /api/auth/oidc", s.requireRole(auth.RoleAdmin, s.handleOIDCConfigGet))
	s.mux.HandleFunc("PUT /api/auth/oidc", s.mutate(auth.RoleAdmin, s.handleOIDCConfigSet))

	// Protection features (threat feeds, whitelist) — admin only; controls what
	// the kernel filter blocks wholesale.
	s.mux.HandleFunc("GET /api/protection/level", s.requireRole(auth.RoleViewer, s.handlePostureGet))
	s.mux.HandleFunc("PUT /api/protection/level", s.mutate(auth.RoleAdmin, s.handlePostureSet))

	s.mux.HandleFunc("GET /api/protection", s.requireRole(auth.RoleAdmin, s.handleProtectionGet))
	s.mux.HandleFunc("PUT /api/protection", s.mutate(auth.RoleAdmin, s.handleProtectionSet))
	s.mux.HandleFunc("POST /api/protection/refresh", s.mutate(auth.RoleAdmin, s.handleProtectionRefresh))

	// CrowdSec console enrollment — admin only; reaches an external service.
	s.mux.HandleFunc("GET /api/protection/crowdsec/status", s.requireRole(auth.RoleAdmin, s.handleCrowdSecStatus))
	s.mux.HandleFunc("POST /api/protection/crowdsec/enroll", s.mutate(auth.RoleAdmin, s.handleCrowdSecEnroll))

	// User management — admin only. Creating a user can mint credentials, so
	// every write is CSRF-guarded and audited.
	s.mux.HandleFunc("GET /api/users", s.requireRole(auth.RoleAdmin, s.handleUsersList))
	s.mux.HandleFunc("POST /api/users", s.mutate(auth.RoleAdmin, s.handleUserCreate))
	s.mux.HandleFunc("PATCH /api/users/{username}", s.mutate(auth.RoleAdmin, s.handleUserUpdate))
	s.mux.HandleFunc("DELETE /api/users/{username}", s.mutate(auth.RoleAdmin, s.handleUserDelete))
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": s.version})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
