package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/AveGamers/edge-protection/internal/system"
)

// SystemService reports and controls the node's own services.
type SystemService interface {
	Statuses() ([]system.Status, error)
	Logs(unit string, lines int) (string, error)
	Restart(unit string) error
	CheckUpdate() (system.UpdateInfo, error)
	UpdateRunning() bool
	StartUpdate(version string) error
}

func (s *Server) systemUnavailable(w http.ResponseWriter) bool {
	if s.system == nil {
		writeError(w, http.StatusServiceUnavailable, "system management is not available")
		return true
	}
	return false
}

func (s *Server) handleSystemUnits(w http.ResponseWriter, _ *http.Request) {
	if s.systemUnavailable(w) {
		return
	}
	units, err := s.system.Statuses()
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, units)
}

func (s *Server) handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	if s.systemUnavailable(w) {
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines == 0 {
		lines = 200
	}
	text, err := s.system.Logs(r.PathValue("unit"), lines)
	if errors.Is(err, system.ErrUnknownUnit) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}

func (s *Server) handleSystemRestart(w http.ResponseWriter, r *http.Request) {
	if s.systemUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)
	unit := r.PathValue("unit")
	if err := s.adminCheck(r)(); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if unit == "edged" {
		// edged may be stopped before it gets to write anything after the restart call.
		s.recordAuditTarget(r, sess.Username, "unit-restart", "requested", "", unit)
	}
	err := s.system.Restart(unit)
	switch {
	case errors.Is(err, system.ErrUnknownUnit):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, system.ErrNotRestartable):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.recordAuditTarget(r, sess.Username, "unit-restart", "error", err.Error(), unit)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if unit != "edged" {
		s.recordAuditTarget(r, sess.Username, "unit-restart", "ok", "", unit)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restarted"})
}

// handleSystemUpdateCheck reports the update state; only ?check=1 asks the
// release source, so polling a running update stays local.
func (s *Server) handleSystemUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if s.systemUnavailable(w) {
		return
	}
	if r.URL.Query().Get("check") != "1" {
		// The background watcher's last result, so the dashboard can show an
		// available update without hitting the release source on every poll.
		s.updMu.Lock()
		info, ok := s.updInfo, s.updOK
		s.updMu.Unlock()
		info.Running = s.system.UpdateRunning()
		if !ok {
			info = system.UpdateInfo{Current: s.version, Running: info.Running}
		}
		writeJSON(w, http.StatusOK, info)
		return
	}
	info, err := s.checkUpdate()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"current": s.version, "running": info.Running, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// checkUpdate asks the release source and remembers a successful answer.
func (s *Server) checkUpdate() (system.UpdateInfo, error) {
	info, err := s.system.CheckUpdate()
	// The running build is the truth; the staged release record can be missing or stale after a manual install.
	if err == nil && s.version != "" && s.version != "dev" {
		info.Current = s.version
		info.Newer = system.VersionLess(s.version, info.Latest)
	}
	if err == nil {
		s.updMu.Lock()
		s.updInfo, s.updOK = info, true
		s.updMu.Unlock()
	}
	return info, err
}

// WatchUpdates checks for a new release now and then every interval, until ctx ends.
func (s *Server) WatchUpdates(ctx context.Context, every time.Duration) {
	if s.system == nil {
		return
	}
	for {
		if _, err := s.checkUpdate(); err != nil {
			s.log.Info("update check failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (s *Server) handleSystemUpdate(w http.ResponseWriter, r *http.Request) {
	if s.systemUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// The body may arrive after the account was demoted; authorize right before dispatch.
	if err := s.adminCheck(r)(); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := s.system.StartUpdate(req.Version); err != nil {
		s.recordAuditTarget(r, sess.Username, "update", "error", err.Error(), req.Version)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAuditTarget(r, sess.Username, "update", "started", "", req.Version)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "update started"})
}
