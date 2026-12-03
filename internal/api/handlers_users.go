package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/AveGamers/edge-protection/internal/auth"
)

// User management is admin-only. It is where accounts for people and for machine
// clients (the MCP adapter) are created, given a role, suspended or removed. The
// guards here exist to make the one truly dangerous outcome — locking every
// administrator out of a production node — impossible to reach by accident: you
// cannot delete or demote yourself, and the last admin cannot be removed,
// demoted or disabled.

type userView struct {
	Username           string    `json:"username"`
	Role               auth.Role `json:"role"`
	HasTOTP            bool      `json:"hasTOTP"`
	Disabled           bool      `json:"disabled"`
	MustChangePassword bool      `json:"mustChangePassword"`
	Service            bool      `json:"service"`
	OIDC               bool      `json:"oidc"`
}

func toUserView(u auth.User) userView {
	return userView{
		Username:           u.Username,
		Role:               u.Role,
		HasTOTP:            u.HasTOTP(),
		Disabled:           u.Disabled,
		MustChangePassword: u.MustChangePassword,
		Service:            u.Service,
		OIDC:               u.OIDC,
	}
}

func (s *Server) handleUsersList(w http.ResponseWriter, _ *http.Request) {
	list := s.auth.Users.List()
	out := make([]userView, 0, len(list))
	for _, u := range list {
		out = append(out, toUserView(u))
	}
	writeJSON(w, http.StatusOK, out)
}

type createUserRequest struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	// Password is optional. When set, the account is usable immediately with it
	// (a service account, e.g. for MCP). When empty, a one-time password is
	// generated, returned once, and must be changed on first login (a person).
	Password string `json:"password"`
	// Service marks a machine account: no forced password change, since there is
	// no interactive first login to perform one. Ignored when Password is empty.
	Service bool `json:"service"`
}

type createUserResponse struct {
	User userView `json:"user"`
	// OneTimePassword is set only when the server generated one — shown once so
	// the admin can hand it over, then never retrievable again.
	OneTimePassword string `json:"oneTimePassword,omitempty"`
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	var req createUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	role := auth.Role(req.Role)
	if !role.Valid() {
		writeError(w, http.StatusBadRequest, "role must be viewer, editor or admin")
		return
	}
	if _, exists := s.auth.Users.Get(req.Username); exists {
		writeError(w, http.StatusConflict, "a user with that name already exists")
		return
	}

	u := auth.User{Username: req.Username, Role: role, Service: req.Service}
	var oneTime string
	if req.Password != "" {
		if len(req.Password) < auth.MinPasswordLen {
			writeError(w, http.StatusBadRequest, "password is too short")
			return
		}
		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not hash password")
			return
		}
		u.PasswordHash = hash
		// A service account logs in unattended; forcing a change would break it.
		// A human given an explicit password still must change it on first use.
		u.MustChangePassword = !req.Service
	} else {
		pw, err := auth.GeneratePassword()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not generate password")
			return
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not hash password")
			return
		}
		u.PasswordHash = hash
		// A person must change the generated password on first login; a service
		// account keeps it (it has no interactive first login).
		u.MustChangePassword = !req.Service
		oneTime = pw
	}

	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if !s.stillAdmin(r) {
		writeError(w, http.StatusUnauthorized, "session no longer valid")
		return
	}
	u, err := s.auth.Users.Create(u)
	if errors.Is(err, auth.ErrUserExists) {
		writeError(w, http.StatusConflict, "a user with that name already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAuditTarget(r, sess.Username, "user-create", "ok", string(role), req.Username)
	writeJSON(w, http.StatusOK, createUserResponse{User: toUserView(u), OneTimePassword: oneTime})
}

type updateUserRequest struct {
	// Any field left nil is unchanged.
	Role     *string `json:"role,omitempty"`
	Disabled *bool   `json:"disabled,omitempty"`
	Password *string `json:"password,omitempty"`
	// Service toggles the machine-account flag. Turning it on clears any pending
	// forced password change, since a service account never performs one.
	Service *bool `json:"service,omitempty"`
	// OIDCRelink unbinds an OIDC account so the next login with its name
	// binds it to that identity (e.g. after an IdP migration).
	OIDCRelink *bool `json:"oidcRelink,omitempty"`
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	username := r.PathValue("username")
	var req updateUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	self := username == sess.Username

	var role auth.Role
	if req.Role != nil {
		role = auth.Role(*req.Role)
		if !role.Valid() {
			writeError(w, http.StatusBadRequest, "role must be viewer, editor or admin")
			return
		}
	}
	var hash string
	if req.Password != nil {
		if len(*req.Password) < auth.MinPasswordLen {
			writeError(w, http.StatusBadRequest, "password is too short")
			return
		}
		var err error
		if hash, err = auth.HashPassword(*req.Password); err != nil {
			writeError(w, http.StatusInternalServerError, "could not hash password")
			return
		}
	}

	// Authorisation is re-checked at commit time, after the (slow) hashing.
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if !s.stillAdmin(r) {
		writeError(w, http.StatusUnauthorized, "session no longer valid")
		return
	}
	if (req.Role != nil && role != auth.RoleAdmin || req.Disabled != nil && *req.Disabled || req.Service != nil && *req.Service) &&
		s.removesLastRecoveryAdmin(username) {
		writeError(w, http.StatusForbidden, "this is the last local admin while SSO is enabled; create another local admin first")
		return
	}
	// The checks run against the record as it is at write time; the store
	// additionally refuses any write that leaves no enabled admin.
	var before auth.User
	u, err := s.auth.Users.Update(username, func(u *auth.User) error {
		before = *u
		if req.Role != nil {
			if role != auth.RoleAdmin && u.Role == auth.RoleAdmin && self {
				return errUserUpdate("you cannot remove your own admin role")
			}
			if role != u.Role {
				u.SessionEpoch++
			}
			u.Role = role
		}
		if req.Disabled != nil {
			if *req.Disabled && self {
				return errUserUpdate("you cannot disable your own account")
			}
			if *req.Disabled && !u.Disabled {
				u.SessionEpoch++
			}
			u.Disabled = *req.Disabled
		}
		if req.Service != nil {
			u.Service = *req.Service
			if u.Service {
				u.MustChangePassword = false
			}
		}
		if req.OIDCRelink != nil && *req.OIDCRelink {
			if !u.OIDC {
				return errUserUpdate("only identity-provider accounts can be re-linked")
			}
			u.OIDCSubject, u.OIDCIssuer, u.OIDCRelink = "", "", true
			u.SessionEpoch++
		}
		if req.Password != nil {
			if self {
				return errUserUpdate("change your own password under Account, which verifies the current one")
			}
			if u.OIDC {
				return errUserUpdate("this account signs in via the identity provider and has no local password")
			}
			u.PasswordHash = hash
			u.SessionEpoch++
			// An admin-set password for another person must be changed on first
			// login. A service account keeps it as final.
			u.MustChangePassword = !u.Service
		}
		return nil
	})
	var uerr errUserUpdate
	switch {
	case errors.As(err, &uerr):
		writeError(w, http.StatusForbidden, string(uerr))
		return
	case errors.Is(err, auth.ErrUserNotFound):
		writeError(w, http.StatusNotFound, "user not found")
		return
	case err != nil:
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if !self && (u.Role != before.Role || u.Disabled != before.Disabled || u.PasswordHash != before.PasswordHash) {
		s.auth.Sessions.DestroyUser(username)
	}
	s.recordAuditTarget(r, sess.Username, "user-update", "ok", string(u.Role), username)
	writeJSON(w, http.StatusOK, toUserView(u))
}

// errUserUpdate is a user-facing refusal from inside a user update.
type errUserUpdate string

func (e errUserUpdate) Error() string { return string(e) }

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	sess, _, _ := sessionFrom(r)
	username := r.PathValue("username")
	if username == sess.Username {
		writeError(w, http.StatusForbidden, "you cannot delete your own account")
		return
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if !s.stillAdmin(r) {
		writeError(w, http.StatusUnauthorized, "session no longer valid")
		return
	}
	if s.removesLastRecoveryAdmin(username) {
		writeError(w, http.StatusForbidden, "this is the last local admin while SSO is enabled; create another local admin first")
		return
	}
	// UserStore.Delete refuses the last admin; this is a clearer message and an
	// audit entry either way.
	if err := s.auth.Users.Delete(username); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	s.auth.Sessions.DestroyUser(username)
	s.recordAuditTarget(r, sess.Username, "user-delete", "ok", "", username)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
