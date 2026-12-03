package main

import (
	"log/slog"
	"net"
	"os"
	"strings"

	"github.com/AveGamers/edge-protection/internal/apply"
	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// legacyWeb reads the dashboard settings installers before the web settings
// wrote for Caddy: EDGE_SITE in the unit override and the tls line beside it.
// ok is false when there is nothing to take over.
func legacyWeb(overridePath, tlsImportPath string) (registry.Web, bool) {
	var web registry.Web
	b, err := os.ReadFile(overridePath)
	if err != nil {
		return web, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if _, v, ok := strings.Cut(strings.TrimSpace(line), "EDGE_SITE="); ok {
			web.Domain = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"`))
		}
	}
	// ":80" (plain HTTP by IP) and "localhost" have no domain to keep.
	if web.Domain == "" || strings.ContainsAny(web.Domain, ":/") || web.Domain == "localhost" || net.ParseIP(web.Domain) != nil {
		return registry.Web{}, false
	}
	t, _ := os.ReadFile(tlsImportPath)
	switch f := strings.Fields(string(t)); {
	case len(f) == 2 && f[0] == "tls" && f[1] == "internal":
		web.TLS = model.TLS{Mode: model.TLSInternal}
	case len(f) == 2 && f[0] == "tls" && strings.Contains(f[1], "@"):
		web.ACME.Email = f[1]
	}
	return web, true
}

// syncWeb takes over the installer's dashboard settings once, then renders
// Caddy from the node, so Caddy always matches it after a start or an update.
func syncWeb(log *slog.Logger, store *registry.NodeStore, a *apply.Applier, marker string) {
	if _, err := os.Stat(marker); os.IsNotExist(err) {
		done := true
		if web, ok := legacyWeb("/etc/systemd/system/caddy.service.d/override.conf", "/etc/caddy/tls.import"); ok {
			if _, err := store.UpdateIf(func(cur registry.Node) (registry.Node, error) {
				cur.Web = web
				return cur, nil
			}); err != nil {
				done = false // retried on the next start
				log.Warn("taking over the dashboard domain failed", "err", err)
			} else {
				log.Info("dashboard domain taken over from the installer", "domain", web.Domain)
			}
		}
		// Once only: a domain the admin removes later must stay removed.
		if done {
			if err := os.WriteFile(marker, nil, 0o600); err != nil {
				log.Warn("recording the web settings takeover failed", "err", err)
			}
		}
	}
	if _, err := a.ApplyWeb(store.Node()); err != nil {
		log.Warn("rendering Caddy at startup failed; the previous config stays", "err", err)
	}
}
