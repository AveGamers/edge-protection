package api

import (
	"net/http"

	"github.com/AveGamers/edge-protection/internal/posture"
)

// PostureService is edged's protection-level control: the single knob that
// moves the whole edge from observing (dry-run) to dropping, fanning out to
// XDP, the sentry L7 budgets and the proposal autonomy at once.
type PostureService interface {
	Current() posture.Level
	Set(level posture.Level, by string) error
}

type postureResponse struct {
	Current posture.Level  `json:"current"`
	Levels  []posture.Info `json:"levels"`
}

func (s *Server) handlePostureGet(w http.ResponseWriter, r *http.Request) {
	if s.posture == nil {
		writeError(w, http.StatusServiceUnavailable, "posture control unavailable")
		return
	}
	writeJSON(w, http.StatusOK, postureResponse{Current: s.posture.Current(), Levels: posture.Catalog})
}

// handlePostureSet changes the protection level. This is the highest-
// consequence change in the product — raising it starts dropping real traffic
// across three layers — so it is audited with the old and new level spelled out.
func (s *Server) handlePostureSet(w http.ResponseWriter, r *http.Request) {
	if s.posture == nil {
		writeError(w, http.StatusServiceUnavailable, "posture control unavailable")
		return
	}
	sess, _, _ := sessionFrom(r)

	var body struct {
		Level posture.Level `json:"level"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !body.Level.Valid() {
		writeError(w, http.StatusBadRequest, "unknown level")
		return
	}
	old := s.posture.Current()
	if err := s.posture.Set(body.Level, sess.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "posture", "ok", string(old)+" -> "+string(body.Level))
	writeJSON(w, http.StatusOK, postureResponse{Current: s.posture.Current(), Levels: posture.Catalog})
}
