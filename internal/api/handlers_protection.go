package api

import (
	"context"
	"net/http"

	"github.com/AveGamers/edge-protection/internal/crowdsec"
	"github.com/AveGamers/edge-protection/internal/threatfeed"
)

// ProtectionService is the threat-feed manager as the API needs it. The concrete
// *threatfeed.Manager satisfies it.
type ProtectionService interface {
	RedactedConfig() threatfeed.Config
	Available() []threatfeed.FetchResult
	Status() threatfeed.Status
	Save(threatfeed.Config) error
	Refresh(ctx context.Context) threatfeed.Status
}

// CrowdSecAdmin drives CrowdSec console enrollment and local bouncer setup.
// *crowdsec.Admin satisfies it.
type CrowdSecAdmin interface {
	Enroll(key string) (string, error)
	EnsureBouncer() (string, error)
	Status() crowdsec.Status
}

// handleProtectionGet returns the config (without secrets), the list of
// available providers, and the last refresh status.
func (s *Server) handleProtectionGet(w http.ResponseWriter, _ *http.Request) {
	if s.protection == nil {
		writeError(w, http.StatusServiceUnavailable, "protection features are not available (no filter attached)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":    s.protection.RedactedConfig(),
		"available": s.protection.Available(),
		"status":    s.protection.Status(),
	})
}

// handleProtectionSet stores a new configuration. Admin-only and audited — it
// controls what the kernel filter blocks wholesale. Secrets are write-only.
func (s *Server) handleProtectionSet(w http.ResponseWriter, r *http.Request) {
	if s.protection == nil {
		writeError(w, http.StatusServiceUnavailable, "protection features are not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	var cfg threatfeed.Config
	if err := decodeJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.protection.Save(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "protection-config", "ok", boolStr(cfg.Enabled))
	writeJSON(w, http.StatusOK, s.protection.RedactedConfig())
}

// handleProtectionRefresh triggers an immediate feed refresh.
func (s *Server) handleProtectionRefresh(w http.ResponseWriter, r *http.Request) {
	if s.protection == nil {
		writeError(w, http.StatusServiceUnavailable, "protection features are not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	ctx, cancel := context.WithTimeout(r.Context(), 60*1e9) // 60s
	defer cancel()
	st := s.protection.Refresh(ctx)
	s.recordAudit(r, sess.Username, "protection-refresh", "ok", "")
	writeJSON(w, http.StatusOK, st)
}

// handleCrowdSecStatus reports whether the CrowdSec instance is enrolled in the
// console.
func (s *Server) handleCrowdSecStatus(w http.ResponseWriter, _ *http.Request) {
	if s.crowdsec == nil {
		writeError(w, http.StatusServiceUnavailable, "CrowdSec management unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.crowdsec.Status())
}

// handleCrowdSecEnroll sets up CrowdSec end to end from one operator action: it
// provisions a local bouncer, wires it into the feed provider (so decisions flow
// into the kernel filter), and enrolls the instance into the console with the
// operator's key. The operator only ever supplies the enroll key; the bouncer
// key is generated and stored automatically. The enroll key is audited as an
// event, never by value — it is a secret that reaches an external service.
func (s *Server) handleCrowdSecEnroll(w http.ResponseWriter, r *http.Request) {
	if s.crowdsec == nil || s.protection == nil {
		writeError(w, http.StatusServiceUnavailable, "CrowdSec management unavailable")
		return
	}
	sess, _, _ := sessionFrom(r)
	var body struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// 1) Local setup first — independent of the enroll key, so CrowdSec protects
	// the node even if the console enrollment is rejected. Provision a bouncer
	// with a key only edged knows, then enable the feed provider with it.
	bouncerKey, err := s.crowdsec.EnsureBouncer()
	if err != nil {
		s.recordAudit(r, sess.Username, "crowdsec-enroll", "failed", "bouncer")
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := s.protection.RedactedConfig()
	if cfg.Providers == nil {
		cfg.Providers = map[string]threatfeed.ProviderConfig{}
	}
	pc := cfg.Providers["crowdsec"]
	pc.Enabled = true
	pc.APIKey = bouncerKey // Save() persists this; other providers' empty keys are kept
	pc.URL = ""            // fall back to the local LAPI default (:8081)
	cfg.Providers["crowdsec"] = pc
	cfg.Enabled = true // CrowdSec can only enforce while the master switch is on
	if err := s.protection.Save(cfg); err != nil {
		s.recordAudit(r, sess.Username, "crowdsec-enroll", "failed", "config")
		writeError(w, http.StatusInternalServerError, "Konfiguration speichern: "+err.Error())
		return
	}

	// 2) Console enrollment — the external step that needs the operator's key.
	msg, err := s.crowdsec.Enroll(body.Key)
	if err != nil {
		s.recordAudit(r, sess.Username, "crowdsec-enroll", "failed", "enroll")
		writeError(w, http.StatusBadRequest,
			"CrowdSec set up locally, but the console connection failed: "+err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "crowdsec-enroll", "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"message": msg})
}
