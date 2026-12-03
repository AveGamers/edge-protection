package api

import (
	"errors"
	"net/http"
	"os"

	"github.com/AveGamers/edge-protection/internal/auth"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp,omitempty"`
}

type meResponse struct {
	Username           string    `json:"username"`
	Role               auth.Role `json:"role"`
	CSRFToken          string    `json:"csrfToken"`
	HasTOTP            bool      `json:"hasTOTP"`
	MustChangePassword bool      `json:"mustChangePassword"`
	// ClientIP is the address this request came from, so the dashboard can
	// warn before an admin restricts management access away from it.
	ClientIP string `json:"clientIp,omitempty"`
	// SetupPending sends an admin to the setup wizard until it is finished or skipped.
	SetupPending bool `json:"setupPending,omitempty"`
}

// handleLogin authenticates and, on success, sets the session cookie.
//
// A required-but-missing TOTP is a distinct 200 response, not an error: the UI
// needs to tell "wrong password" from "now show me the code field", and
// collapsing them would make the second factor feel broken.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if len(req.Username) > maxUsernameLen {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	client := clientIP(r)
	accountKey := client + "|" + req.Username
	// Throttled attempts are not audited: an attacker past the limit must not
	// be able to keep filling the audit log.
	// The source budget only counts failed sign-ins, so busy shared addresses
	// (NAT, VPN) with successful logins are not locked out.
	// A slot first: an overload rejection must not cost an account attempt.
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		writeError(w, http.StatusServiceUnavailable, "too many sign-ins in progress; try again shortly")
		return
	}
	if !s.sourceLimit.Allowed(client) || !s.logins.Reserve(accountKey) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}

	result, user, err := s.auth.AuthenticateLocal(req.Username, req.Password, req.TOTP)
	switch result {
	case auth.LoginNeedTOTP:
		writeJSON(w, http.StatusOK, map[string]bool{"needTOTP": true})
		return
	case auth.LoginFailed:
		s.sourceLimit.Fail(client)
		s.recordAudit(r, req.Username, "login", "failed", errText(err))
		// One generic message for every failure reason, so the response does
		// not reveal whether the username exists or the TOTP was the problem.
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	case auth.LoginOK, auth.LoginMustChangePassword:
		s.logins.Success(accountKey)
	}

	token, err := s.auth.IssueSession(user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	s.setSessionCookie(w, token, s.auth.Sessions.AbsoluteTTL())
	s.recordAudit(r, user.Username, "login", "ok", "")

	sess, _ := s.auth.Sessions.Lookup(token)
	writeJSON(w, http.StatusOK, meResponse{
		Username:           user.Username,
		Role:               user.Role,
		CSRFToken:          sess.CSRFToken,
		HasTOTP:            user.HasTOTP(),
		MustChangePassword: result == auth.LoginMustChangePassword,
		SetupPending:       user.Role == auth.RoleAdmin && s.setupPending(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	_, token, _ := sessionFrom(r)
	s.auth.Sessions.Destroy(token)
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed out"})
}

// handleMe returns the current identity, including the CSRF token the client
// must echo on mutating requests.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	u, ok := s.auth.Users.Get(sess.Username)
	if !ok {
		// The account was deleted out from under a live session. End it.
		writeError(w, http.StatusUnauthorized, "account no longer exists")
		return
	}
	writeJSON(w, http.StatusOK, meResponse{
		Username:           u.Username,
		Role:               u.Role,
		CSRFToken:          sess.CSRFToken,
		HasTOTP:            u.HasTOTP(),
		MustChangePassword: u.MustChangePassword,
		ClientIP:           clientIP(r),
		SetupPending:       u.Role == auth.RoleAdmin && s.setupPending(),
	})
}

type changePasswordRequest struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

// handleChangePassword lets a user set their own password after proving the
// current one. This is the one write that requires the current credential even
// for an admin — a hijacked session should not be able to lock the real owner
// out by changing their password.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	// A service account never changes its own password — its credential lives in
	// a config or environment file and must stay stable. An admin rotates it via
	// the user-management API instead. An OIDC account has no local password at
	// all; its identity lives in the provider.
	if u, ok := s.auth.Users.Get(sess.Username); ok {
		if u.Service {
			writeError(w, http.StatusForbidden, "service accounts cannot change their own password; ask an admin to rotate it")
			return
		}
		if u.OIDC {
			writeError(w, http.StatusForbidden, "this account signs in via the identity provider; there is no local password")
			return
		}
	}
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.New) < auth.MinPasswordLen {
		writeError(w, http.StatusBadRequest, "new password must be at least 12 characters")
		return
	}

	client := clientIP(r)
	accountKey := client + "|" + sess.Username
	if !s.sourceLimit.Allowed(client) || !s.logins.Reserve(accountKey) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}
	epoch, ok := s.auth.VerifyCurrentPassword(sess.Username, req.Current)
	if !ok {
		s.sourceLimit.Fail(client)
		s.recordAudit(r, sess.Username, "password-change", "failed", "wrong current password")
		writeError(w, http.StatusForbidden, "current password is incorrect")
		return
	}

	if err := s.auth.ChangePasswordAt(sess.Username, req.New, epoch); err != nil {
		if errors.Is(err, auth.ErrCredentialChanged) {
			writeError(w, http.StatusConflict, "your account changed meanwhile; sign in again")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not change password")
		return
	}
	s.logins.Success(accountKey)
	s.recordAudit(r, sess.Username, "password-change", "ok", "")
	// ChangePassword destroyed all sessions including this one; the client must
	// sign in again with the new password.
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "password changed, sign in again"})
}

// handleTOTPEnroll generates a secret and QR code. It does not yet enable TOTP:
// the user must prove they can produce a code (handleTOTPConfirm) before it is
// enforced, so a mis-scanned QR does not lock them out.
func (s *Server) handleTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	enroll, err := auth.GenerateTOTP(sess.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate TOTP")
		return
	}
	writeJSON(w, http.StatusOK, enroll)
}

type totpConfirmRequest struct {
	Secret string `json:"secret"`
	Code   string `json:"code"`
	// CurrentCode is required when replacing an existing second factor and
	// Password when enrolling the first one, so a hijacked session can do
	// neither without proving the credential.
	CurrentCode string `json:"currentCode,omitempty"`
	Password    string `json:"password,omitempty"`
}

// handleTOTPConfirm enables TOTP once the user has proven a working code.
func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	var req totpConfirmRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !auth.VerifyTOTP(req.Code, req.Secret) {
		writeError(w, http.StatusBadRequest, "code did not match; check your authenticator and try again")
		return
	}
	limitKey := "totp:" + sess.Username
	if !s.logins.Reserve(limitKey) {
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return
	}
	epoch, passwordOK := s.auth.VerifyCurrentPassword(sess.Username, req.Password)
	_, err := s.auth.Users.Update(sess.Username, func(u *auth.User) error {
		if u.Disabled || u.SessionEpoch != sess.Epoch {
			return errCurrentTOTP
		}
		if u.HasTOTP() {
			if !s.auth.ConsumeTOTP(u.Username, req.CurrentCode, u.TOTPSecret) {
				return errCurrentTOTP
			}
		} else if !passwordOK || epoch != u.SessionEpoch {
			return errCurrentTOTP
		}
		u.TOTPSecret = req.Secret
		// Sessions from before the factor existed must not outlive it.
		u.SessionEpoch++
		return nil
	})
	switch {
	case errors.Is(err, errCurrentTOTP):
		s.recordAudit(r, sess.Username, "totp-enroll", "failed", "credential proof missing or wrong")
		writeError(w, http.StatusForbidden, "confirm with your password (first setup) or a code from your current authenticator (replacement)")
		return
	case errors.Is(err, auth.ErrUserNotFound):
		writeError(w, http.StatusUnauthorized, "account no longer exists")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "could not save TOTP")
		return
	}
	s.logins.Success(limitKey)
	s.clearSessionCookie(w)
	s.recordAudit(r, sess.Username, "totp-enroll", "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "two-factor enabled"})
}

var errCurrentTOTP = errors.New("credential proof for TOTP change missing or wrong")

// maxUsernameLen bounds what a login request can push into logs and keys.
const maxUsernameLen = 128

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) setupPending() bool {
	if s.setupPendingFile == "" {
		return false
	}
	_, err := os.Stat(s.setupPendingFile)
	return err == nil
}

// handleSetupDone records that the setup wizard was finished or skipped.
func (s *Server) handleSetupDone(w http.ResponseWriter, r *http.Request) {
	if s.setupPendingFile == "" {
		writeError(w, http.StatusServiceUnavailable, "setup state is not available")
		return
	}
	if err := os.Remove(s.setupPendingFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "recording the finished setup failed")
		return
	}
	sess, _, _ := sessionFrom(r)
	s.recordAudit(r, sess.Username, "setup-done", "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
