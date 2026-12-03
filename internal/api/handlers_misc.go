package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/AveGamers/edge-protection/internal/auth"
	"github.com/AveGamers/edge-protection/internal/registry"
)

var errBadPrefix = errors.New("not a valid IP address or prefix")

func (s *Server) handleWGDevices(w http.ResponseWriter, r *http.Request) {
	if s.wg == nil {
		writeError(w, http.StatusServiceUnavailable, "WireGuard is not available")
		return
	}
	devices, err := s.wg.Devices()
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read WireGuard state")
		return
	}
	// wg.Device carries no private-key field; this is safe to serialise.
	writeJSON(w, http.StatusOK, devices)
}

func (s *Server) handleServicesList(w http.ResponseWriter, r *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	writeJSON(w, http.StatusOK, s.registry.Node())
}

var errNodeSettings = errors.New("only admins may change WAN, management, tunnel or web settings")

var errSessionGone = errors.New("session no longer valid")

// nodeSettingsChanged reports whether b differs from a outside the service
// list. These fields shape the firewall and management access, which is
// admin territory; editors manage services only.
func nodeSettingsChanged(a, b registry.Node) bool {
	a.Services, b.Services = nil, nil
	// Compared as JSON so nil and empty slices from a round trip count as equal.
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA != nil || errB != nil || !bytes.Equal(ja, jb)
}

// handleServicesUpdate replaces the service list. Only Services is taken from
// the request; node settings and tunnels stay as they are, so a page holding
// an older copy of the node cannot undo changes made elsewhere. The registry
// validates the result and cannot express a catch-all route.
func (s *Server) handleServicesUpdate(w http.ResponseWriter, r *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	sess, _, _ := sessionFrom(r)

	var req registry.Node
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid node configuration")
		return
	}
	saved, err := s.registry.UpdateIf(func(cur registry.Node) (registry.Node, error) {
		if _, ok := s.currentRole(r); !ok {
			return cur, errSessionGone
		}
		cur.Services = req.Services
		return cur, nil
	})
	if s.writeUpdateError(w, err) {
		return
	}
	s.recordAudit(r, sess.Username, "services-update", "ok", strconv.Itoa(len(saved.Services))+" services")
	writeJSON(w, http.StatusOK, saved)
}

// handleNodeUpdate changes the node's own settings (name, interface, public
// addresses, management access, web ports). Services and tunnels are kept.
// Admin only.
func (s *Server) handleNodeUpdate(w http.ResponseWriter, r *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	sess, _, _ := sessionFrom(r)

	var req registry.Node
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid node settings")
		return
	}
	saved, err := s.registry.UpdateIf(func(cur registry.Node) (registry.Node, error) {
		if err := s.adminCheck(r)(); err != nil {
			return cur, err
		}
		if req.WAN != cur.WAN {
			// A typo would match no traffic yet leave SSH and the dashboard up, so confirming would not catch it.
			if _, err := net.InterfaceByName(req.WAN); err != nil {
				return cur, fmt.Errorf("interface %q does not exist on this node", req.WAN)
			}
		}
		cur.Name, cur.WAN, cur.PublicAddrs = req.Name, req.WAN, req.PublicAddrs
		cur.Management, cur.WebPorts = req.Management, req.WebPorts
		return cur, nil
	})
	if s.writeUpdateError(w, err) {
		return
	}
	s.recordAudit(r, sess.Username, "node-update", "ok", saved.WAN)
	writeJSON(w, http.StatusOK, saved)
}

// writeUpdateError answers a failed registry update and reports whether it did.
func (s *Server) writeUpdateError(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, errSessionGone):
		writeError(w, http.StatusUnauthorized, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
	return true
}

// handleServicesHistory lists the saved past versions of the node config.
func (s *Server) handleServicesHistory(w http.ResponseWriter, _ *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	writeJSON(w, http.StatusOK, s.registry.History())
}

type rollbackRequest struct {
	ID string `json:"id"`
}

// handleServicesRollback restores a past version as the current config. It does
// not itself apply — the operator applies afterwards, seeing the restored state
// first.
func (s *Server) handleServicesRollback(w http.ResponseWriter, r *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	var req rollbackRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	err := s.registry.RollbackIf(req.ID, func(cur, target registry.Node) error {
		role, ok := s.currentRole(r)
		if !ok {
			return errSessionGone
		}
		if !role.AtLeast(auth.RoleAdmin) && nodeSettingsChanged(cur, target) {
			return errNodeSettings
		}
		return nil
	})
	if errors.Is(err, errSessionGone) {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if errors.Is(err, errNodeSettings) {
		writeError(w, http.StatusForbidden, "this version changes node settings; only admins may restore it")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAuditTarget(r, sess.Username, "services-rollback", "ok", "", req.ID)
	writeJSON(w, http.StatusOK, s.registry.Node())
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if s.audit == nil {
		writeJSON(w, http.StatusOK, []struct{}{})
		return
	}
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, s.audit.Recent(limit))
}

// recordAuditTarget is recordAudit with an explicit target (a prefix, a service
// name), for actions that operate on a named object.
func (s *Server) recordAuditTarget(r *http.Request, user, action, outcome, detail, target string) {
	if s.audit == nil {
		return
	}
	s.audit.Record(auth.Event{
		Time:    time.Now(),
		User:    user,
		Action:  action,
		Outcome: outcome,
		Detail:  detail,
		Target:  target,
		From:    clientIP(r),
	})
}
