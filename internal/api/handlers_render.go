package api

import (
	"errors"
	"net/http"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/AveGamers/edge-protection/internal/apply"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// ApplyService renders the stored registry onto the live services. *apply.Applier
// satisfies it; the interface keeps the API testable and free of exec/systemd.
type ApplyService interface {
	Validate(node registry.Node) error
	ApplyWith(node registry.Node, authorize func() error) (apply.Result, error)
	ApplyFirewallWith(node registry.Node, authorize func() error) (apply.FirewallResult, error)
	ConfirmFirewallWith(id string, authorize func() error) error
	PendingFirewall() (id string, deadline time.Time, ok bool)
}

// handleServicesValidate renders the current registry and checks it (edge-sentry
// --check) without touching anything live. It is the "look before you apply"
// step behind the editor's preview.
func (s *Server) handleServicesValidate(w http.ResponseWriter, _ *http.Request) {
	if s.apply == nil || s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "apply is not available")
		return
	}
	if err := s.apply.Validate(s.registry.Node()); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleServicesApply writes the rendered config and restarts edge-sentry and
// gate. Admin-only and audited: it restarts data-path services (a brief
// reconnect for players). Validation runs first; a failed restart rolls back to
// the previous config automatically.
func (s *Server) handleServicesApply(w http.ResponseWriter, r *http.Request) {
	if s.apply == nil || s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "apply is not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	res, err := s.apply.ApplyWith(s.registry.Node(), s.adminCheck(r))
	if err != nil {
		s.recordAudit(r, sess.Username, "services-apply", "error", err.Error())
		writeError(w, applyErrStatus(err), err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "services-apply", "ok", joinStrings(res.Restarted))
	writeJSON(w, http.StatusOK, res)
}

// handleFirewallApply applies the rendered nftables ruleset under the fw-guard
// watchdog. It is the riskiest action in the product — a bad rule can cut the
// control connection — so it is admin-only, audited, and must be confirmed
// within the returned window or it rolls back automatically.
func (s *Server) handleFirewallApply(w http.ResponseWriter, r *http.Request) {
	if s.apply == nil || s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "apply is not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	res, err := s.apply.ApplyFirewallWith(s.registry.Node(), s.adminCheck(r))
	if err != nil {
		s.recordAudit(r, sess.Username, "firewall-apply", "error", err.Error())
		writeError(w, applyErrStatus(err), err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "firewall-apply", "applied", "awaiting confirmation")
	writeJSON(w, http.StatusOK, struct {
		apply.FirewallResult
		Remaining int `json:"remaining"`
	}{res, secondsLeft(res.Deadline)})
}

// applyErrStatus maps an apply failure to its HTTP status: a session revoked
// during the operation is 401, anything else a failed downstream action.
func applyErrStatus(err error) int {
	if errors.Is(err, errSessionGone) {
		return http.StatusUnauthorized
	}
	return http.StatusBadGateway
}

// handleFirewallPending lets the UI restore the confirm prompt after a reload.
func (s *Server) handleFirewallPending(w http.ResponseWriter, _ *http.Request) {
	if s.apply == nil {
		writeJSON(w, http.StatusOK, map[string]any{"pending": false})
		return
	}
	id, deadline, ok := s.apply.PendingFirewall()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"pending": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": true, "id": id, "deadline": deadline, "remaining": secondsLeft(deadline)})
}

// secondsLeft lets the UI count down without trusting the browser's clock.
func secondsLeft(deadline time.Time) int {
	return max(0, int(time.Until(deadline).Seconds()))
}

// handleFirewallConfirm disarms the watchdog and persists the ruleset for boot.
func (s *Server) handleFirewallConfirm(w http.ResponseWriter, r *http.Request) {
	if s.apply == nil {
		writeError(w, http.StatusServiceUnavailable, "apply is not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.apply.ConfirmFirewallWith(req.ID, s.adminCheck(r)); err != nil {
		if errors.Is(err, errSessionGone) {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		s.recordAudit(r, sess.Username, "firewall-confirm", "error", err.Error())
		status := http.StatusBadGateway
		if errors.Is(err, apply.ErrNoPendingFirewall) || errors.Is(err, apply.ErrStaleFirewallConfirm) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "firewall-confirm", "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "confirmed"})
}

func joinStrings(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

// handleServicesRendered renders the configuration the current registry would
// produce — the edge-sentry YAML, the gate YAML and the nftables ruleset — as
// text, so an operator can review exactly what a change means before applying
// it. Read-only: it renders from the stored registry and touches nothing live.
func (s *Server) handleServicesRendered(w http.ResponseWriter, _ *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	node := s.registry.Node()
	out := struct {
		Sentry   string            `json:"sentry"`
		Gate     string            `json:"gate"`
		Firewall string            `json:"firewall"`
		Caddy    string            `json:"caddy,omitempty"`
		Errors   map[string]string `json:"errors,omitempty"`
	}{Errors: map[string]string{}}

	if sc, err := node.Sentry(); err != nil {
		out.Errors["sentry"] = err.Error()
	} else if b, err := yaml.Marshal(sc); err != nil {
		out.Errors["sentry"] = err.Error()
	} else {
		out.Sentry = string(b)
	}

	if gc, err := node.Gate(); err != nil {
		out.Errors["gate"] = err.Error()
	} else if b, err := yaml.Marshal(gc); err != nil {
		out.Errors["gate"] = err.Error()
	} else {
		out.Gate = string(b)
	}

	if fc, err := node.Firewall(); err != nil {
		out.Errors["firewall"] = err.Error()
	} else if txt, err := fc.Render(); err != nil {
		out.Errors["firewall"] = err.Error()
	} else {
		out.Firewall = txt
	}

	if cc, err := node.Caddy(nil); err != nil {
		out.Errors["caddy"] = err.Error()
	} else {
		out.Caddy = string(cc.File)
	}

	if len(out.Errors) == 0 {
		out.Errors = nil
	}
	writeJSON(w, http.StatusOK, out)
}
