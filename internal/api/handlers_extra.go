package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/wg"
)

// handlePlayers reports how many players are online. Best-effort: an
// unreachable service contributes zero and is marked, rather than failing the
// whole request — one down backend must not blank the dashboard tile.
func (s *Server) handlePlayers(w http.ResponseWriter, _ *http.Request) {
	if s.players == nil {
		writeJSON(w, http.StatusOK, PlayerCount{})
		return
	}
	pc, err := s.players.Players()
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not query player counts")
		return
	}
	writeJSON(w, http.StatusOK, pc)
}

// handleMetricsRange serves the dashboard graphs. The client asks for a named
// series (traffic_rx, blocked_pps, …) over a window; the server maps the name
// to a fixed PromQL query, so no arbitrary query reaches Prometheus.
func (s *Server) handleMetricsRange(w http.ResponseWriter, r *http.Request) {
	if s.metrics == nil {
		writeError(w, http.StatusServiceUnavailable, "metrics are not available")
		return
	}
	series := r.URL.Query().Get("series")
	if series == "" {
		writeError(w, http.StatusBadRequest, "series parameter is required")
		return
	}
	// An unknown series is bad input, not an upstream failure — reject it as
	// 400 before we bother Prometheus, and keep 502 meaning "Prometheus broke".
	if _, ok := namedSeries[series]; !ok {
		writeError(w, http.StatusBadRequest, "unknown series")
		return
	}
	window := 60 * time.Minute
	if m := r.URL.Query().Get("minutes"); m != "" {
		if n, err := strconv.Atoi(m); err == nil && n > 0 && n <= 1440 {
			window = time.Duration(n) * time.Minute
		}
	}
	// Aim for roughly 120 points regardless of window, so the payload stays
	// small and the sparkline stays legible.
	step := window / 120
	if step < 15*time.Second {
		step = 15 * time.Second
	}

	points, err := s.metrics.Range(series, window, step)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, points)
}

// --- alerts (Discord) ------------------------------------------------------

func (s *Server) handleAlertsGet(w http.ResponseWriter, _ *http.Request) {
	if s.alerts == nil {
		writeJSON(w, http.StatusOK, map[string]bool{"configured": false})
		return
	}
	set, err := s.alerts.WebhookConfigured()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read alert config")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"configured": set})
}

type alertsRequest struct {
	WebhookURL string `json:"webhookUrl"`
}

// handleAlertsSet stores the Discord webhook and reloads the alert manager. The
// URL is write-only from the API's side: it goes in, but never comes back out,
// so it cannot leak to a browser after the fact.
func (s *Server) handleAlertsSet(w http.ResponseWriter, r *http.Request) {
	if s.alerts == nil {
		writeError(w, http.StatusServiceUnavailable, "alerting is not configured")
		return
	}
	sess, _, _ := sessionFrom(r)
	var req alertsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.alerts.SetWebhook(req.WebhookURL); err != nil {
		writeError(w, http.StatusBadGateway, "could not update alert config: "+err.Error())
		return
	}
	action := "alerts-set"
	if req.WebhookURL == "" {
		action = "alerts-clear"
	}
	s.recordAudit(r, sess.Username, action, "ok", "discord webhook")
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// --- WireGuard writes ------------------------------------------------------

func (s *Server) wgUnavailable(w http.ResponseWriter) bool {
	if s.wg == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard is not available")
		return true
	}
	return false
}

// --- WireGuard config files (wg-quick .conf as the source of truth) --------
//
// The operator edits the real /etc/wireguard/<iface>.conf as text. These
// endpoints list/read/write/create/delete those files; edged validates and
// applies each change (syncconf on a live interface, wg-quick up on a new one).
// The .conf carries the interface private key, so read and write are all
// editor-gated — a viewer never sees a key.

// handleWGConfigList returns the names of every interface config.
func (s *Server) handleWGConfigList(w http.ResponseWriter, _ *http.Request) {
	if s.wgUnavailable(w) {
		return
	}
	names, err := s.wg.ListConfigs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, http.StatusOK, names)
}

// handleWGConfigGet returns the raw text of one config. Editor-gated: the text
// includes the interface private key.
func (s *Server) handleWGConfigGet(w http.ResponseWriter, r *http.Request) {
	if s.wgUnavailable(w) {
		return
	}
	text, err := s.wg.ReadConfig(r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": r.PathValue("name"), "text": text})
}

type wgConfigRequest struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// handleWGConfigPut writes and applies an edited config. Consequential on a live
// node — the tunnel carries backend traffic — so it is editor-gated, CSRF
// protected and audited.
func (s *Server) handleWGConfigPut(w http.ResponseWriter, r *http.Request) {
	if s.wgUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)
	name := r.PathValue("name")

	var req wgConfigRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	s.wgMu.Lock()
	defer s.wgMu.Unlock()
	if err := s.adminCheck(r)(); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := s.tunnelPrecheck(name, req.Text); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.wg.WriteConfig(name, req.Text); err != nil {
		s.recordAuditTarget(r, sess.Username, "wg-write-config", "error", name, err.Error())
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAuditTarget(r, sess.Username, "wg-write-config", "ok", name, "")
	if !s.syncTunnel(w, r, name, req.Text) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "config applied"})
}

// handleWGConfigNew creates a new interface config. With empty text edged writes
// a template with a freshly generated private key and returns the public key for
// the far end; with text it writes and applies what was sent.
func (s *Server) handleWGConfigNew(w http.ResponseWriter, r *http.Request) {
	if s.wgUnavailable(w) {
		return
	}
	var req wgConfigRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if publicKey, ok := s.createTunnel(w, r, req.Name, req.Text, nil); ok {
		writeJSON(w, http.StatusOK, map[string]string{"status": "config created", "publicKey": publicKey})
	}
}

// createTunnel creates and records a new interface; empty text writes the
// template. check, if set, runs under the tunnel lock before anything changes.
// On failure it writes the error response and returns false.
func (s *Server) createTunnel(w http.ResponseWriter, r *http.Request, name, text string, check func() error) (string, bool) {
	sess, _, _ := sessionFrom(r)
	s.wgMu.Lock()
	defer s.wgMu.Unlock()
	if err := s.adminCheck(r)(); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return "", false
	}
	// Empty text means the template, so its port is checked too.
	tmpl := text
	if strings.TrimSpace(tmpl) == "" {
		tmpl = wg.TemplateText
	}
	if check != nil {
		if err := check(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return "", false
		}
	}
	if err := s.tunnelPrecheck(name, tmpl); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	publicKey, err := s.wg.NewConfig(name, text)
	if err != nil {
		s.recordAuditTarget(r, sess.Username, "wg-new-config", "error", name, err.Error())
		writeError(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	s.recordAuditTarget(r, sess.Username, "wg-new-config", "ok", name, publicKey)
	saved, err := s.wg.ReadConfig(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "tunnel created, but reading it back to record its port failed; save it once more")
		return "", false
	}
	return publicKey, s.syncTunnel(w, r, name, saved)
}

// handleWGConfigDelete brings the interface down and removes its config file.
func (s *Server) handleWGConfigDelete(w http.ResponseWriter, r *http.Request) {
	if s.wgUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)
	name := r.PathValue("name")

	s.wgMu.Lock()
	defer s.wgMu.Unlock()
	if err := s.adminCheck(r)(); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := s.wg.DeleteConfig(name); err != nil {
		s.recordAuditTarget(r, sess.Username, "wg-delete-config", "error", name, err.Error())
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAuditTarget(r, sess.Username, "wg-delete-config", "ok", name, "")
	if !s.syncTunnel(w, r, name, "") {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "config removed"})
}

// tunnelsWith returns tunnels with name's entry set to port. A removed config
// drops the entry. A config without a ListenPort keeps the recorded port: the
// device keeps listening on it when the field is left out. Other fields of an
// existing entry are kept.
func tunnelsWith(tunnels []registry.Tunnel, name string, port uint16, removed bool) []registry.Tunnel {
	out := make([]registry.Tunnel, 0, len(tunnels)+1)
	found := false
	for _, t := range tunnels {
		if t.Interface != name {
			out = append(out, t)
			continue
		}
		found = true
		if removed {
			continue
		}
		if port != 0 {
			t.ListenPort = port
		}
		out = append(out, t)
	}
	if !found && port != 0 {
		out = append(out, registry.Tunnel{Interface: name, ListenPort: port})
	}
	return out
}

// tunnelPrecheck rejects a config whose listen port the node could not record
// (e.g. a port a UDP service already forwards), before WireGuard is changed.
func (s *Server) tunnelPrecheck(name, text string) error {
	if s.registry == nil {
		return nil
	}
	p, err := wg.ListenPort(text)
	if err != nil {
		return err
	}
	n := s.registry.Node()
	for _, t := range n.Tunnels {
		if p != 0 && t.Interface != name && int(t.ListenPort) == p {
			return fmt.Errorf("tunnel %s already uses port %d", t.Interface, p)
		}
	}
	if p == 0 {
		for _, t := range n.Tunnels {
			// Without the line the port is random after the next restart, while peers and the firewall keep the old one.
			if t.Interface == name && t.ListenPort != 0 {
				return fmt.Errorf("keep \"ListenPort = %d\": peers and the firewall use that port", t.ListenPort)
			}
		}
	}
	n.Tunnels = tunnelsWith(n.Tunnels, name, uint16(p), false)
	return n.Validate()
}

// syncTunnel records the tunnel's listen port in the node so the firewall
// opens it on its next apply. On failure it writes the error response and
// returns false: the WireGuard change is live, its firewall entry is not.
func (s *Server) syncTunnel(w http.ResponseWriter, r *http.Request, name, text string) bool {
	if s.registry == nil {
		return true
	}
	var port uint16
	if text != "" {
		p, err := wg.ListenPort(text)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "tunnel applied, but its listen port could not be read: "+err.Error())
			return false
		}
		port = uint16(p)
	}
	_, err := s.registry.UpdateIf(func(cur registry.Node) (registry.Node, error) {
		if err := s.adminCheck(r)(); err != nil {
			return cur, err
		}
		cur.Tunnels = tunnelsWith(cur.Tunnels, name, port, text == "")
		return cur, nil
	})
	if err != nil {
		s.log.Warn("recording tunnel in the node failed", "tunnel", name, "err", err)
		writeError(w, http.StatusInternalServerError, "tunnel applied, but recording its port for the firewall failed; save it once more: "+err.Error())
		return false
	}
	return true
}
