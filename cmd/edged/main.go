// Command edged is the edge-protection control plane.
//
// It serves the authenticated REST API — and, once built, the embedded web
// interface — that manages the XDP filter, the firewall, WireGuard and the
// service registry. It is the one process that holds the privileges to change
// the node, kept separate from the data-path processes so a control-plane fault
// cannot take packet handling down.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AveGamers/edge-protection/internal/analysis"
	"github.com/AveGamers/edge-protection/internal/api"
	"github.com/AveGamers/edge-protection/internal/apply"
	"github.com/AveGamers/edge-protection/internal/auth"
	"github.com/AveGamers/edge-protection/internal/branding"
	"github.com/AveGamers/edge-protection/internal/crowdsec"
	"github.com/AveGamers/edge-protection/internal/proposals"
	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/sampling"
	"github.com/AveGamers/edge-protection/internal/system"
	"github.com/AveGamers/edge-protection/internal/threatfeed"
	"github.com/AveGamers/edge-protection/internal/version"
	"github.com/AveGamers/edge-protection/internal/wg"
	"github.com/AveGamers/edge-protection/internal/xdp"
	"github.com/AveGamers/edge-protection/web"
)

func main() {
	var (
		listen          = flag.String("listen", "127.0.0.1:8080", "API bind address (front it with Caddy for TLS)")
		stateDir        = flag.String("state", "/var/lib/edge-protection", "directory for users, audit log and config")
		pinPath         = flag.String("xdp-pin", xdp.DefaultPinPath, "XDP map pin directory")
		insecure        = flag.Bool("insecure-cookies", false, "do not set the Secure cookie flag (plain-HTTP local testing only)")
		grafanaURL      = flag.String("grafana", "", "reverse-proxy Grafana at /grafana behind this login, e.g. http://127.0.0.1:3000")
		prometheusURL   = flag.String("prometheus", "http://127.0.0.1:9090", "Prometheus base URL for the dashboard graphs")
		alertmanagerURL = flag.String("alertmanager", "http://127.0.0.1:9093", "Alertmanager base URL for the alert config reload")
		gateAddr        = flag.String("gate-addr", "127.0.0.1:25566", "gate address for player-count status pings")
		neverBlock      = flag.String("never-block", "", "comma-separated prefixes the proposal engine must never block, in addition to loopback, private ranges and the node's own addresses (e.g. the tunnel peer's public IP)")
		protectionGate  = flag.String("protection-gate", "/run/edge-protection/protection-gate.json", "path to the soft-block gate (VPN/GeoIP ranges + username allow list) edge-sentry reads")
		postureGate     = flag.String("posture-gate", "/run/edge-protection/posture.json", "path to the posture tuning file edge-sentry reads for its L7 rate budgets")
		initAdmin       = flag.String("init-admin", "", "create an admin with this username and a printed one-time password, then exit")
		showVersion     = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("edged", version.Get())
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// State the control plane owns: accounts, audit trail.
	users, err := auth.LoadUserStore(*stateDir + "/users.json")
	if err != nil {
		fatal(log, "loading users", err)
	}
	auditLog, err := auth.OpenAuditLog(*stateDir+"/audit.jsonl", 1000)
	if err != nil {
		fatal(log, "opening audit log", err)
	}
	defer auditLog.Close()

	if *initAdmin != "" {
		if err := seedAdmin(users, *initAdmin); err != nil {
			fatal(log, "seeding admin", err)
		}
		return
	}
	if users.Count() == 0 {
		log.Warn("no users configured; create one with: edged --init-admin <username>")
	}

	authn := &auth.Authenticator{
		Provider: auth.ProviderLocal,
		Users:    users,
		Sessions: auth.NewSessionStore(auth.SessionConfig{}),
		Audit:    auditLog,
		Log:      log,
	}
	// Sessions survive a planned restart (update): saved on shutdown, read once here.
	sessionsFile := *stateDir + "/sessions.json"
	if err := authn.Sessions.Load(sessionsFile); err != nil {
		log.Warn("restoring sessions", "err", err)
	}

	// The service registry, persisted to state and seeded from the live node on
	// a fresh install so the UI shows real services immediately.
	nodeStore, err := registry.LoadNodeStore(*stateDir+"/node.json", seedNode())
	if err != nil {
		fatal(log, "loading node config", err)
	}

	// OIDC config store (persisted). OIDC runs alongside local login; the store
	// is always loaded so an admin can configure it from the UI, and the API
	// activates it when enabled.
	brandingStore, err := branding.Load(*stateDir)
	if err != nil {
		log.Warn("branding", "err", err)
	}
	oidcStore, err := auth.LoadOIDCStore(*stateDir + "/oidc.json")
	if err != nil {
		fatal(log, "loading OIDC config", err)
	}

	// Optional subsystems: the API degrades to 503 for any that are absent, so
	// edged still serves logins and status when the filter is not loaded.
	applier := apply.New(apply.Options{
		Runner: apply.NewOSRunner(), Log: log,
		ActiveNodePath: *stateDir + "/firewall-active.json",
		WebSecrets:     *stateDir + "/web-secrets.json",
		CaddyServices:  *stateDir + "/caddy-services.json",
		LegacySites:    "/etc/edge-protection/caddy-sites.caddy",
		CurrentWeb:     func() registry.Web { return nodeStore.Node().Web },
	})
	syncWeb(log, nodeStore, applier, *stateDir+"/web-migrated")
	// Records applied services even while the filter is unavailable, so the
	// port sync knows them once it is back.
	portSync := &portSyncApplier{Applier: applier, log: log, path: *stateDir + "/services-applied.json"}

	promMetrics := api.NewPrometheusMetrics(*prometheusURL)
	promMetrics.Device = func() string { return nodeStore.Node().WAN }
	opts := api.Options{
		Auth:          authn,
		Audit:         auditLog,
		Logger:        log,
		Registry:      nodeStore,
		Version:       version.Get().Version,
		SecureCookies: !*insecure,
		Metrics:       promMetrics,
		Alerts: &api.EnvAlerts{
			EnvPath:        "/etc/edge-protection/monitoring.env",
			Template:       "/usr/local/share/edge-protection/alertmanager.yml",
			RenderedConfig: "/etc/prometheus/alertmanager.yml",
			ReloadURL:      *alertmanagerURL + "/-/reload",
		},
		Players:      &api.ServicePlayerCounter{Registry: nodeStore, GateAddr: *gateAddr},
		OIDC:         oidcStore,
		Apply:        portSync,
		Web:          applier,
		WebSecrets:   *stateDir + "/web-secrets.json",
		SetupPending: *stateDir + "/setup-pending",
		Branding:     brandingStore,
		// CrowdSec console enrollment shells out to cscli with a longer timeout,
		// since it contacts the CrowdSec API over the network.
		CrowdSec: crowdsec.NewAdmin(&apply.OSRunner{Timeout: 60 * time.Second}),
		// The update check contacts the release source; edge-update's own curl deadline is 60s.
		System: &system.Manager{Run: &apply.OSRunner{Timeout: 90 * time.Second}},
	}
	var loader *xdp.Loader
	if l, err := xdp.Open(*pinPath); err != nil {
		log.Warn("XDP filter not available; its endpoints will return 503", "err", err)
	} else {
		defer l.Close()
		loader = l
		opts.XDP = l
		portSync.ports = l
	}
	if m, err := wg.New(); err != nil {
		log.Warn("WireGuard not available; its endpoints will return 503", "err", err)
	} else {
		defer m.Close()
		// Bring up every /etc/wireguard/*.conf that is not already up, so tunnels
		// survive a reboot without `systemctl enable wg-quick@`. A bad config is
		// logged, not fatal — one broken .conf must not stop startup.
		if err := m.EnsureConfigsUp(); err != nil {
			log.Warn("could not bring up all WireGuard configs at startup", "err", err)
		}
		opts.WG = m
	}

	// Traffic analysis and the proposal workflow. The proposal store
	// loads regardless so its history and any pending decisions survive a
	// restart and stay visible; it can only enforce when the filter is attached.
	// The analyzer runs only with a filter, since it feeds on the filter's flow
	// samples. Autonomy is off by default — every proposal waits for a human.
	extraNever, err := parsePrefixList(*neverBlock)
	if err != nil {
		fatal(log, "parsing --never-block", err)
	}
	never := neverBlockPrefixes(nodeStore.Node(), extraNever)
	liveNever := func() []netip.Prefix {
		seen := map[netip.Prefix]bool{}
		var out []netip.Prefix
		for _, n := range append(nodeStore.Revisions(), applier.ActiveFirewallNodes()...) {
			for _, p := range neverBlockPrefixes(n, extraNever) {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
		return out
	}
	opts.NeverBlock = liveNever
	var enforcer proposals.Enforcer
	if loader != nil {
		enforcer = loader
	}
	propStore, err := proposals.Load(proposals.Options{
		Path:           *stateDir + "/proposals.json",
		Enforcer:       enforcer,
		NeverBlock:     never,
		NeverBlockFunc: liveNever,
	})
	if err != nil {
		fatal(log, "loading proposals", err)
	}
	opts.Proposals = propStore

	// Protection posture: the single control that moves the whole edge from
	// dry-run to dropping, fanning out to XDP, the sentry L7 budgets and the
	// proposal autonomy. Restore and re-apply the level the node was left in.
	postureCtl := newPostureController(loader, propStore, *postureGate, *stateDir+"/posture.json", log)
	// Ports first: the filter must not enforce before every service has its
	// policy, so it stays in dry-run until the sync has succeeded.
	portsOK := true
	if loader != nil {
		if err := loader.UpdateConfig(func(c *xdp.Config) { c.Enforce = false }); err != nil {
			portsOK = false
			log.Error("setting XDP dry-run for startup failed; posture not restored", "err", err)
		} else if err := portSync.syncStartup(); err != nil {
			portsOK = false
			log.Error("syncing XDP port policies failed; filter stays in dry-run", "err", err)
		}
	}
	if portsOK {
		if err := postureCtl.ApplyCurrent(); err != nil {
			log.Warn("applying startup posture failed", "err", err)
		}
	}
	opts.Posture = postureCtl

	proposerCtx, cancelProposer := context.WithCancel(context.Background())
	defer cancelProposer()

	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		// Short interval: an expired specific entry shadows any broader block
		// until it is removed.
		reap := time.NewTicker(time.Minute)
		defer reap.Stop()
		for {
			select {
			case <-proposerCtx.Done():
				return
			case <-t.C:
				authn.Sessions.Reap()
			case <-reap.C:
				if loader == nil {
					continue
				}
				if n, err := loader.ReapExpired(); err != nil {
					log.Warn("reaping expired XDP blocks failed", "err", err)
				} else if n > 0 {
					log.Debug("reaped expired XDP blocks", "count", n)
				}
			}
		}
	}()

	// Threat-feed protection: external IP reputation enforced in the XDP
	// blocklist. Needs the filter; without it the endpoints report unavailable.
	if loader != nil {
		tfStore, err := threatfeed.LoadStore(*stateDir + "/protection.json")
		if err != nil {
			fatal(log, "loading protection config", err)
		}
		tfManager := threatfeed.NewManager(loader, tfStore, log).WithGate(*protectionGate).WithNeverBlock(liveNever).WithCache(*stateDir + "/protection-cache.json")
		tfManager.Start(proposerCtx)
		opts.Protection = tfManager
	}
	if loader != nil {
		acfg := analysis.DefaultConfig()
		analyzer := analysis.New(acfg, time.Now())
		opts.Analysis = analyzer

		// Adaptive sampling: coarse baseline, fine while the analysis is watched
		// or an attack is live. Owns the filter's pass-sampling fields from here.
		sampler := sampling.New(loader, sampling.Options{}, log)
		sampler.Start(proposerCtx)
		opts.Sampling = sampler

		startProposer(proposerCtx, loader, analyzer, propStore, sampler, acfg.Window, log)
	}

	srv := api.NewServer(opts)
	// Release lookups are rate-limited (GitHub: 60/h per IP); every 6 hours is plenty.
	go srv.WatchUpdates(proposerCtx, 6*time.Hour)

	// Compose the root handler: the API owns /api, the embedded SPA owns
	// everything else. Kept in edged rather than the api package so the api
	// package has no dependency on the web bundle and stays trivially testable.
	root := http.NewServeMux()
	root.Handle("/api/", srv.Handler())

	// Optional Grafana single sign-on: a session good for edged is good for
	// Grafana, no second login. edged verifies the session and injects the
	// auth-proxy header; Grafana faces only edged, never the internet.
	if *grafanaURL != "" {
		gp, err := grafanaProxy(*grafanaURL, authn)
		if err != nil {
			fatal(log, "setting up Grafana proxy", err)
		}
		root.Handle("/grafana/", gp)
		log.Info("Grafana single sign-on enabled", "upstream", *grafanaURL)
	}

	if web.Available() {
		root.Handle("/", securityHeaders(web.Handler()))
		log.Info("web interface embedded")
	} else {
		root.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "web interface not built into this binary (run: make web)", http.StatusNotFound)
		})
		log.Warn("no web interface embedded; serving API only")
	}

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	log.Info("edged listening", "addr", *listen, "users", users.Count())
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatal(log, "serving", err)
	}
	if err := authn.Sessions.Save(sessionsFile); err != nil {
		log.Warn("saving sessions", "err", err)
	}
	log.Info("edged stopped")
}

// seedAdmin creates an admin account with a printed one-time password that must
// be changed on first login. This is how a fresh install gets its first
// credential without ever writing a password into a config file.
func seedAdmin(users *auth.UserStore, username string) error {
	pw, err := auth.GeneratePassword()
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := users.Put(auth.User{
		Username:           username,
		Role:               auth.RoleAdmin,
		PasswordHash:       hash,
		MustChangePassword: true,
	}); err != nil {
		return err
	}
	fmt.Printf("Created admin %q.\n", username)
	fmt.Printf("One-time password: %s\n", pw)
	fmt.Println("You must change it on first login.")
	return nil
}

// securityHeaders sets the headers that harden the SPA against a class of
// browser-side attacks: a strict CSP so injected script cannot run, and the
// usual anti-clickjacking and MIME-sniffing headers. The CSP allows the inline
// styles and the data: TOTP QR image the app actually uses, and nothing else.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; " +
		"img-src 'self' data:; " +
		"style-src 'self' 'unsafe-inline'; " +
		"script-src 'self'; " +
		"connect-src 'self'; " +
		"frame-src 'self'; " +
		"frame-ancestors 'self'; " +
		"base-uri 'self'; " +
		"form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func fatal(log *slog.Logger, what string, err error) {
	log.Error("fatal: "+what, "err", err)
	os.Exit(1)
}
