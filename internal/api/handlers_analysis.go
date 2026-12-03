package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/AveGamers/edge-protection/internal/analysis"
	"github.com/AveGamers/edge-protection/internal/proposals"
	"github.com/AveGamers/edge-protection/internal/sampling"
)

// SamplingControl is the adaptive sampler as the API drives it: note that
// someone is watching, force a deep capture, and report the mode.
type SamplingControl interface {
	Touch()
	ForceDeep(time.Duration)
	Status() sampling.Status
}

// manualDeepCapture is how long a manual "capture finer" request holds the deep
// mode, independent of viewer polling.
const manualDeepCapture = 5 * time.Minute

// AnalysisSource is the traffic analyzer as the API needs it: a point-in-time
// snapshot of the last completed window.
type AnalysisSource interface {
	Snapshot() analysis.Snapshot
}

// ProposalService is the proposals store as the API needs it. The concrete
// *proposals.Store satisfies it; the interface keeps the API testable with a
// fake and free of the enforcer.
type ProposalService interface {
	List() []proposals.Proposal
	Get(id string) (*proposals.Proposal, error)
	Approve(id, by string) (*proposals.Proposal, error)
	Reject(id, by, note string) (*proposals.Proposal, error)
	Rollback(id, by string) (*proposals.Proposal, error)
}

// handleAnalysis serves the analyzer's latest snapshot: rates, top-talkers and
// findings. Read-only, viewer and up.
func (s *Server) handleAnalysis(w http.ResponseWriter, _ *http.Request) {
	if s.analysis == nil {
		writeError(w, http.StatusServiceUnavailable, "traffic analysis is not available")
		return
	}
	// Fetching the analysis is exactly the signal that someone is watching, so
	// it keeps the capture deep while the page (or an agent) polls.
	if s.sampling != nil {
		s.sampling.Touch()
	}

	snap := s.analysis.Snapshot()
	// Drop top-talkers that are already blocked: they are handled, so surfacing
	// them as if they still needed attention is noise. Only when the filter is
	// attached — without it there is nothing to check against.
	if s.xdp != nil && len(snap.TopTalkers) > 0 {
		kept := snap.TopTalkers[:0:0]
		for _, t := range snap.TopTalkers {
			if blocked, err := s.xdp.Contains(t.Addr); err == nil && blocked {
				continue
			}
			kept = append(kept, t)
		}
		snap.TopTalkers = kept
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleSamplingStatus(w http.ResponseWriter, _ *http.Request) {
	if s.sampling == nil {
		writeJSON(w, http.StatusOK, map[string]any{"mode": "off"})
		return
	}
	writeJSON(w, http.StatusOK, s.sampling.Status())
}

// handleSamplingDeep forces a fine capture for a few minutes, for the "capture
// finer" button. Editor-gated and audited: it raises the load on the data path,
// modestly and temporarily, but deliberately.
func (s *Server) handleSamplingDeep(w http.ResponseWriter, r *http.Request) {
	if s.sampling == nil {
		writeError(w, http.StatusServiceUnavailable, "sampling control is not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	s.sampling.ForceDeep(manualDeepCapture)
	s.recordAudit(r, sess.Username, "sampling-deep", "ok", manualDeepCapture.String())
	writeJSON(w, http.StatusOK, s.sampling.Status())
}

func (s *Server) handleProposalsList(w http.ResponseWriter, _ *http.Request) {
	if s.proposals == nil {
		writeJSON(w, http.StatusOK, []proposals.Proposal{})
		return
	}
	writeJSON(w, http.StatusOK, s.proposals.List())
}

// proposalError maps the store's sentinel errors onto HTTP status codes so a
// client can tell "not found" from "wrong state" from "refused".
func proposalError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, proposals.ErrNotFound):
		writeError(w, http.StatusNotFound, "proposal not found")
	case errors.Is(err, proposals.ErrWrongState):
		writeError(w, http.StatusConflict, "proposal is not in a state that allows this")
	case errors.Is(err, proposals.ErrExempt):
		writeError(w, http.StatusForbidden, "target is on the never-block list")
	case errors.Is(err, proposals.ErrNoEnforcer):
		writeError(w, http.StatusServiceUnavailable, "filter is not attached; cannot enforce")
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

func (s *Server) handleProposalApprove(w http.ResponseWriter, r *http.Request) {
	if s.proposals == nil {
		writeError(w, http.StatusServiceUnavailable, "proposals are not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	id := r.PathValue("id")
	p, err := s.proposals.Approve(id, sess.Username)
	if err != nil {
		s.recordAuditTarget(r, sess.Username, "proposal-approve", "error", err.Error(), id)
		proposalError(w, err)
		return
	}
	s.recordAuditTarget(r, sess.Username, "proposal-approve", "ok", p.Prefix.String(), id)
	writeJSON(w, http.StatusOK, p)
}

type proposalRejectRequest struct {
	Note string `json:"note"`
}

func (s *Server) handleProposalReject(w http.ResponseWriter, r *http.Request) {
	if s.proposals == nil {
		writeError(w, http.StatusServiceUnavailable, "proposals are not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	id := r.PathValue("id")
	var req proposalRejectRequest
	// A note is optional; an empty or absent body is fine.
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
	}
	p, err := s.proposals.Reject(id, sess.Username, req.Note)
	if err != nil {
		proposalError(w, err)
		return
	}
	s.recordAuditTarget(r, sess.Username, "proposal-reject", "ok", req.Note, id)
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleProposalRollback(w http.ResponseWriter, r *http.Request) {
	if s.proposals == nil {
		writeError(w, http.StatusServiceUnavailable, "proposals are not available")
		return
	}
	sess, _, _ := sessionFrom(r)
	id := r.PathValue("id")
	p, err := s.proposals.Rollback(id, sess.Username)
	if err != nil {
		s.recordAuditTarget(r, sess.Username, "proposal-rollback", "error", err.Error(), id)
		proposalError(w, err)
		return
	}
	s.recordAuditTarget(r, sess.Username, "proposal-rollback", "ok", p.Prefix.String(), id)
	writeJSON(w, http.StatusOK, p)
}
