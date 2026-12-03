package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/AveGamers/edge-protection/internal/auth"
)

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxToken
)

// sessionFrom returns the authenticated session attached by requireAuth.
func sessionFrom(r *http.Request) (*auth.Session, string, bool) {
	sess, ok := r.Context().Value(ctxSession).(*auth.Session)
	if !ok {
		return nil, "", false
	}
	token, _ := r.Context().Value(ctxToken).(string)
	return sess, token, true
}

// requireAuth authenticates the request from its session cookie. It is the gate
// every protected route passes through.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "not signed in")
			return
		}
		sess, u, err := s.auth.ResolveSession(c.Value)
		if err != nil {
			s.clearSessionCookie(w)
			writeError(w, http.StatusUnauthorized, "session expired")
			return
		}
		if u.MustChangePassword && !passwordChangeExempt(r) {
			writeError(w, http.StatusForbidden, "password change required")
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		ctx = context.WithValue(ctx, ctxToken, c.Value)
		next(w, r.WithContext(ctx))
	}
}

// stillAdmin re-resolves the request's session and reports whether it still
// belongs to an admin. Long-running admin writes call it after taking adminMu,
// so a session revoked while the request waited cannot commit.
func (s *Server) stillAdmin(r *http.Request) bool {
	role, ok := s.currentRole(r)
	return ok && role.AtLeast(auth.RoleAdmin)
}

// adminCheck returns an authorisation callback for long-running admin
// operations, evaluated at their commit point.
func (s *Server) adminCheck(r *http.Request) func() error {
	return func() error {
		if !s.stillAdmin(r) {
			return errSessionGone
		}
		return nil
	}
}

// currentRole re-resolves the request's session at the mutation boundary,
// after the body was read, so a session revoked or demoted meanwhile cannot
// commit with its old rights.
func (s *Server) currentRole(r *http.Request) (auth.Role, bool) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil {
		return "", false
	}
	sess, _, err := s.auth.ResolveSession(c.Value)
	if err != nil {
		return "", false
	}
	return sess.Role, true
}

// passwordChangeExempt lists the only endpoints a user with a pending forced
// password change may call.
func passwordChangeExempt(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/me", "POST /api/me/password", "POST /api/logout":
		return true
	}
	return false
}

// requireRole wraps requireAuth and additionally enforces a minimum role. A
// request from a signed-in user who lacks the role is 403 and audited — an
// authorisation denial is exactly the kind of event worth recording.
func (s *Server) requireRole(min auth.Role, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		sess, _, _ := sessionFrom(r)
		if !sess.Role.AtLeast(min) {
			s.recordAudit(r, sess.Username, "authz", "denied",
				string(sess.Role)+" < "+string(min))
			writeError(w, http.StatusForbidden, "insufficient permissions")
			return
		}
		next(w, r)
	})
}

// requireCSRF guards state-changing requests. The session cookie rides along on
// any request the browser makes, so it alone cannot prove intent; a matching
// token in a header the attacker cannot read does. GET/HEAD are exempt because
// they must not change state anyway.
func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next(w, r)
			return
		}
		sess, _, ok := sessionFrom(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "not signed in")
			return
		}
		header := r.Header.Get("X-CSRF-Token")
		if header == "" || !auth.ConstantTimeEqual(header, sess.CSRFToken) {
			writeError(w, http.StatusForbidden, "missing or invalid CSRF token")
			return
		}
		next(w, r)
	}
}

// mutate composes the guards a state-changing endpoint needs: authenticated,
// at least the given role, and a valid CSRF token. One call instead of three
// nested wrappers at every write handler, so none is ever forgotten.
func (s *Server) mutate(min auth.Role, next http.HandlerFunc) http.HandlerFunc {
	return s.requireRole(min, s.requireCSRF(next))
}

// recoverPanic turns a handler panic into a 500 instead of a killed server.
// One bad request must not take the whole control plane down.
func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", v,
					"stack", string(debug.Stack()))
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// logRequests logs method, path, status and duration. statusRecorder captures
// the code the handler wrote.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Debug("request",
			"method", r.Method, "path", r.URL.Path,
			"status", rec.status, "dur", time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.written {
		r.status = code
		r.written = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.written = true
	return r.ResponseWriter.Write(b)
}

// --- response helpers ------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// Defence-in-depth headers on every JSON response.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// errorResponse is the single shape all errors take, so a client parses one
// thing. The message is safe to show a user: no internal detail leaks through.
type errorResponse struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

// decodeJSON reads a JSON body with a size cap, rejecting unknown fields so a
// typo in a client request is an error rather than a silently ignored setting.
func strictUnmarshal(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func decodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20) // 1 MiB is ample for config
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// recordAudit is the API's single audit entry point, stamping the client
// address and the target automatically.
func (s *Server) recordAudit(r *http.Request, user, action, outcome, detail string) {
	if s.audit == nil {
		return
	}
	s.audit.Record(auth.Event{
		Time:    time.Now(),
		User:    user,
		Action:  action,
		Outcome: outcome,
		Detail:  detail,
		From:    clientIP(r),
	})
}

// clientNetwork groups a client into its /24 (IPv4) or /48 (IPv6), for limits
// that address rotation within one allocation must not bypass.
func clientNetwork(r *http.Request) string {
	a, err := netip.ParseAddr(clientIP(r))
	if err != nil {
		return clientIP(r)
	}
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// clientIP returns the request's source address. X-Forwarded-For is trusted
// only from a loopback peer (the local Caddy), and only its last hop, which is
// the one Caddy appended itself.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !peer.IsLoopback() {
		return host
	}
	fwd := r.Header.Get("X-Forwarded-For")
	if fwd == "" {
		return host
	}
	last := strings.TrimSpace(fwd[strings.LastIndex(fwd, ",")+1:])
	if a, err := netip.ParseAddr(last); err == nil {
		return a.Unmap().String()
	}
	return host
}
