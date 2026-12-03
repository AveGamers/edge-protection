// Package api is the control plane's HTTP interface.
//
// It is the authenticated boundary in front of everything the other packages
// can do: the XDP filter, the firewall, WireGuard, the service registry. The
// web SPA and edgectl both speak to it, so the rules it enforces — who is
// logged in, what their role permits, what gets audited — apply uniformly no
// matter which client calls.
//
// The subsystems are reached through narrow interfaces so the API can be
// tested end to end with fakes, without a kernel or root.
package api

import (
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/AveGamers/edge-protection/internal/auth"
	"github.com/AveGamers/edge-protection/internal/branding"
	"github.com/AveGamers/edge-protection/internal/system"
)

// Server holds the API's dependencies and routing.
type Server struct {
	auth  *auth.Authenticator
	audit *auth.AuditLog
	wgMu  sync.Mutex // serialises WireGuard changes with their node update
	log   *slog.Logger

	xdp              XDPService
	wg               WGService
	registry         RegistryService
	metrics          MetricsQuerier
	alerts           AlertsConfig
	players          PlayerCounter
	analysis         AnalysisSource
	proposals        ProposalService
	sampling         SamplingControl
	apply            ApplyService
	web              WebService
	webSecrets       string
	setupPendingFile string
	webMu            sync.Mutex
	branding         *branding.Store
	updMu            sync.Mutex
	updInfo          system.UpdateInfo
	updOK            bool
	protection       ProtectionService
	crowdsec         CrowdSecAdmin
	posture          PostureService
	system           SystemService
	oidc             *oidcRuntime
	logins           *loginLimiter // per source and account; a success clears it
	sourceLimit      *loginLimiter // per source across all accounts; never cleared
	loginSlots       chan struct{}
	adminMu          sync.Mutex // serialises OIDC policy changes with user changes (recovery admin)
	neverBlock       func() []netip.Prefix

	// version is shown in the UI footer so an operator can tell at a glance
	// which build a node is running.
	version string

	// secureCookies controls the Secure flag. On behind TLS (the normal case,
	// via Caddy); can be turned off for a plain-HTTP local test.
	secureCookies bool

	mux *http.ServeMux
}

// Options configures a Server. The service fields may be nil; endpoints that
// need a missing subsystem return 503 rather than panicking, so the control
// plane still serves logins and status when, say, XDP is not loaded.
type Options struct {
	Auth     *auth.Authenticator
	Audit    *auth.AuditLog
	Logger   *slog.Logger
	XDP      XDPService
	WG       WGService
	Registry RegistryService
	Metrics  MetricsQuerier
	Alerts   AlertsConfig
	Players  PlayerCounter
	// NeverBlock returns the prefixes a manual block must not touch
	// (management, tunnel peers, the node itself), evaluated per request so
	// configuration changes apply without a restart.
	NeverBlock func() []netip.Prefix
	Analysis   AnalysisSource
	Proposals  ProposalService
	Sampling   SamplingControl
	Apply      ApplyService
	Protection ProtectionService
	CrowdSec   CrowdSecAdmin
	Posture    PostureService
	System     SystemService
	Web        WebService
	WebSecrets string // path of web-secrets.json
	// SetupPending is a file the installer creates on a fresh node: while it
	// exists, admins are sent to the setup wizard. Removed when the wizard ends.
	SetupPending  string
	OIDC          *auth.OIDCStore
	Branding      *branding.Store
	Version       string
	SecureCookies bool
}

// NewServer builds the API and registers its routes.
func NewServer(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	s := &Server{
		auth:             opts.Auth,
		audit:            opts.Audit,
		log:              opts.Logger,
		xdp:              opts.XDP,
		wg:               opts.WG,
		registry:         opts.Registry,
		metrics:          opts.Metrics,
		alerts:           opts.Alerts,
		players:          opts.Players,
		analysis:         opts.Analysis,
		proposals:        opts.Proposals,
		posture:          opts.Posture,
		system:           opts.System,
		sampling:         opts.Sampling,
		apply:            opts.Apply,
		web:              opts.Web,
		webSecrets:       opts.WebSecrets,
		setupPendingFile: opts.SetupPending,
		branding:         opts.Branding,
		protection:       opts.Protection,
		crowdsec:         opts.CrowdSec,
		version:          opts.Version,
		secureCookies:    opts.SecureCookies,
		mux:              http.NewServeMux(),
		logins:           newLoginLimiter(10, 15*time.Minute),
		sourceLimit:      newLoginLimiter(60, 15*time.Minute),
		loginSlots:       make(chan struct{}, 16),
		neverBlock:       opts.NeverBlock,
	}
	if opts.OIDC != nil {
		s.oidc = newOIDCRuntime(opts.OIDC)
	}
	s.routes()
	return s
}

// Handler returns the root handler, wrapped in the always-on middleware:
// panic recovery, then request logging. Auth and CSRF are applied per-route,
// because the login and health endpoints must remain reachable without them.
func (s *Server) Handler() http.Handler {
	return s.recoverPanic(s.logRequests(s.mux))
}

// SessionCookieName is the name of the session cookie edged sets. Exported so
// the Grafana SSO proxy can read the same cookie.
const SessionCookieName = "edge_session"

// setSessionCookie writes the session cookie with the hardening flags that
// make a stolen or forged cookie hard to use: HttpOnly keeps JavaScript from
// reading it, SameSite=Strict keeps it off cross-site requests, Secure keeps
// it off plain HTTP.
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(maxAge.Seconds()),
	})
}

// clearSessionCookie expires the cookie on logout.
func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
