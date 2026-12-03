package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/AveGamers/edge-protection/internal/branding"
)

// brandingView is the public form: the login page and favicon need it before
// anyone signs in, so it carries nothing that is not already on screen.
type brandingView struct {
	Name      string `json:"name"`
	Accent    string `json:"accent"`
	LoginText string `json:"loginText"`
	Logo      string `json:"logo"` // URL, empty without a logo
}

func viewOf(b branding.Settings) brandingView {
	v := brandingView{Name: b.Name, Accent: b.Accent, LoginText: b.LoginText}
	if b.LogoType != "" {
		v.Logo = fmt.Sprintf("/api/branding/logo?v=%d", b.LogoVersion)
	}
	return v
}

func (s *Server) handleBrandingGet(w http.ResponseWriter, _ *http.Request) {
	if s.branding == nil {
		writeJSON(w, http.StatusOK, brandingView{})
		return
	}
	writeJSON(w, http.StatusOK, viewOf(s.branding.Get()))
}

func writeBrandingError(w http.ResponseWriter, err error) {
	if errors.Is(err, branding.ErrInvalid) {
		writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), branding.ErrInvalid.Error()+": "))
		return
	}
	writeError(w, http.StatusInternalServerError, "could not store branding")
}

func (s *Server) handleBrandingLogo(w http.ResponseWriter, r *http.Request) {
	if s.branding == nil {
		writeError(w, http.StatusNotFound, "no logo")
		return
	}
	logo, ct := s.branding.Logo()
	if logo == nil {
		writeError(w, http.StatusNotFound, "no logo")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	// Only the current versioned URL may be cached for good; anything else
	// (bare URL, an old version) must revalidate.
	if r.URL.Query().Get("v") == strconv.FormatInt(s.branding.Get().LogoVersion, 10) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	_, _ = w.Write(logo)
}

type brandingRequest struct {
	Name      string `json:"name"`
	Accent    string `json:"accent"`
	LoginText string `json:"loginText"`
}

func (s *Server) handleBrandingSet(w http.ResponseWriter, r *http.Request) {
	if s.branding == nil {
		writeError(w, http.StatusServiceUnavailable, "branding is not configured")
		return
	}
	sess, _, _ := sessionFrom(r)
	var req brandingRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.branding.SetText(req.Name, req.Accent, req.LoginText); err != nil {
		writeBrandingError(w, err)
		return
	}
	s.recordAudit(r, sess.Username, "branding-set", "ok", "")
	writeJSON(w, http.StatusOK, viewOf(s.branding.Get()))
}

func (s *Server) handleBrandingLogoSet(w http.ResponseWriter, r *http.Request) {
	if s.branding == nil {
		writeError(w, http.StatusServiceUnavailable, "branding is not configured")
		return
	}
	sess, _, _ := sessionFrom(r)
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, branding.MaxLogoBytes+1))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("logo is larger than %d KiB", branding.MaxLogoBytes>>10))
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read logo")
		return
	}
	if err := s.branding.SetLogo(data); err != nil {
		writeBrandingError(w, err)
		return
	}
	s.recordAudit(r, sess.Username, "branding-logo-set", "ok", "")
	writeJSON(w, http.StatusOK, viewOf(s.branding.Get()))
}

func (s *Server) handleBrandingLogoDelete(w http.ResponseWriter, r *http.Request) {
	if s.branding == nil {
		writeError(w, http.StatusServiceUnavailable, "branding is not configured")
		return
	}
	sess, _, _ := sessionFrom(r)
	if err := s.branding.ClearLogo(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, sess.Username, "branding-logo-clear", "ok", "")
	writeJSON(w, http.StatusOK, viewOf(s.branding.Get()))
}
