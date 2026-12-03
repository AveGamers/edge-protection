package auth

import (
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Provider selects how users prove who they are.
type Provider string

const (
	// ProviderLocal authenticates against the local user store with a password
	// and optional TOTP. The default; depends on nothing external.
	ProviderLocal Provider = "local"

	// ProviderEmail sends a one-time sign-in link. Roles still come from the
	// local store, keyed by e-mail address.
	ProviderEmail Provider = "email"

	// ProviderOIDC delegates identity to Authentik, PocketID or any OIDC
	// provider. Roles are mapped from a claim.
	ProviderOIDC Provider = "oidc"
)

// LoginResult reports the outcome of a login attempt beyond success or
// failure, so the UI knows whether to prompt for a second factor or a password
// change rather than just saying "no".
type LoginResult int

const (
	// LoginFailed means bad credentials. Deliberately indistinguishable from a
	// missing user to a caller, to avoid revealing which usernames exist.
	LoginFailed LoginResult = iota
	// LoginOK means fully authenticated; a session may be issued.
	LoginOK
	// LoginNeedTOTP means the password was right but a TOTP code is required.
	LoginNeedTOTP
	// LoginMustChangePassword means authentication succeeded but the account
	// is flagged to set a new password first.
	LoginMustChangePassword
)

// Login-related errors.
var (
	ErrBadCredentials  = errors.New("auth: invalid username or password")
	ErrAccountDisabled = errors.New("auth: account is disabled")
	ErrTOTPRequired    = errors.New("auth: a TOTP code is required")
	ErrBadTOTP         = errors.New("auth: invalid TOTP code")
)

// Authenticator ties the user store, sessions and the configured provider
// together into the operations the API calls.
type Authenticator struct {
	Provider Provider
	Users    *UserStore
	Sessions *SessionStore
	Log      *slog.Logger

	// Audit records security-relevant events. May be nil.
	Audit *AuditLog

	totpMu   sync.Mutex
	usedTOTP map[string]time.Time
}

// totpReplayWindow covers the full validity of a code (current step ± skew).
const totpReplayWindow = 90 * time.Second

// ConsumeTOTP verifies a code against secret and rejects any code already
// accepted for this user within its validity window, so an observed code
// cannot be replayed.
func (a *Authenticator) ConsumeTOTP(username, code, secret string) bool {
	if !VerifyTOTP(code, secret) {
		return false
	}
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	now := timeNow()
	if a.usedTOTP == nil {
		a.usedTOTP = make(map[string]time.Time)
	}
	for k, t := range a.usedTOTP {
		if now.Sub(t) > totpReplayWindow {
			delete(a.usedTOTP, k)
		}
	}
	key := username + "\x00" + code
	if _, used := a.usedTOTP[key]; used {
		return false
	}
	a.usedTOTP[key] = now
	return true
}

// VerifyCurrentPassword re-checks a signed-in user's password, for operations
// that must prove possession of the credential.
// It returns the session epoch the check ran against, for ChangePasswordAt.
func (a *Authenticator) VerifyCurrentPassword(username, password string) (uint64, bool) {
	u, ok := a.Users.Get(username)
	if !ok || u.PasswordHash == "" || u.OIDC || u.Disabled {
		_, _ = VerifyPassword(password, dummyHash)
		return 0, false
	}
	valid, err := VerifyPassword(password, u.PasswordHash)
	return u.SessionEpoch, err == nil && valid
}

// ErrCredentialChanged means the account changed between verification and
// the write, so the self-service change is refused.
var ErrCredentialChanged = errors.New("auth: account changed during the request")

// AuthenticateLocal verifies a password (and TOTP, if enrolled) for the local
// provider.
//
// The password is always hashed even when the user does not exist, so the
// response time does not reveal which usernames are real. This is the standard
// username-enumeration defence and costs one hash we would otherwise skip.
func (a *Authenticator) AuthenticateLocal(username, password, totpCode string) (LoginResult, User, error) {
	u, ok := a.Users.Get(username)
	if !ok {
		// Burn a hash so a missing user takes as long as a wrong password.
		_, _ = VerifyPassword(password, dummyHash)
		a.audit(username, "login", "failed", "unknown user")
		return LoginFailed, User{}, ErrBadCredentials
	}
	if u.Disabled {
		a.audit(username, "login", "failed", "account disabled")
		return LoginFailed, User{}, ErrAccountDisabled
	}
	if u.OIDC || u.PasswordHash == "" {
		// Identity lives in the IdP; a leftover local hash must not work.
		_, _ = VerifyPassword(password, dummyHash)
		a.audit(username, "login", "failed", "no local password")
		return LoginFailed, User{}, ErrBadCredentials
	}

	valid, err := VerifyPassword(password, u.PasswordHash)
	if err != nil || !valid {
		a.audit(username, "login", "failed", "bad password")
		return LoginFailed, User{}, ErrBadCredentials
	}

	if u.HasTOTP() {
		if totpCode == "" {
			return LoginNeedTOTP, u, ErrTOTPRequired
		}
		if !a.ConsumeTOTP(username, totpCode, u.TOTPSecret) {
			a.audit(username, "login", "failed", "bad TOTP")
			return LoginFailed, User{}, ErrBadTOTP
		}
	}

	if u.MustChangePassword {
		a.audit(username, "login", "ok", "must change password")
		return LoginMustChangePassword, u, nil
	}

	a.audit(username, "login", "ok", string(a.Provider))
	return LoginOK, u, nil
}

// IssueSession creates a session for an authenticated user and returns the
// cookie token.
func (a *Authenticator) IssueSession(u User) (string, error) {
	return a.Sessions.CreateAt(u.Username, u.Role, u.SessionEpoch)
}

// ResolveSession validates a session token against the live user record. It is
// the single check every authenticated entry point (API, Grafana proxy) uses:
// the account must exist, be enabled and still be at the session's epoch, and
// the returned role is the user's current one, not the issue-time snapshot.
func (a *Authenticator) ResolveSession(token string) (*Session, User, error) {
	sess, err := a.Sessions.Lookup(token)
	if err != nil {
		return nil, User{}, err
	}
	u, ok := a.Users.Get(sess.Username)
	if !ok || u.Disabled || u.SessionEpoch != sess.Epoch {
		a.Sessions.Destroy(token)
		return nil, User{}, ErrNoSession
	}
	sess.Role = u.Role
	return sess, u, nil
}

// ChangePassword sets a new password, clears the must-change flag, and ends all
// of the user's existing sessions — a password change should not leave an old,
// possibly compromised, session alive.
func (a *Authenticator) ChangePassword(username, newPassword string) error {
	return a.changePassword(username, newPassword, nil)
}

// ChangePasswordAt is a self-service password change that only commits if the
// account is still at the epoch its current password was verified under, and
// still eligible (enabled, local, not a service account).
func (a *Authenticator) ChangePasswordAt(username, newPassword string, epoch uint64) error {
	return a.changePassword(username, newPassword, func(u *User) error {
		if u.SessionEpoch != epoch || u.Disabled || u.OIDC || u.Service {
			return ErrCredentialChanged
		}
		return nil
	})
}

func (a *Authenticator) changePassword(username, newPassword string, check func(*User) error) error {
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err := a.Users.Update(username, func(u *User) error {
		if check != nil {
			if err := check(u); err != nil {
				return err
			}
		}
		u.PasswordHash = hash
		u.MustChangePassword = false
		u.SessionEpoch++
		return nil
	}); err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return ErrBadCredentials
		}
		return err
	}
	a.Sessions.DestroyUser(username)
	a.audit(username, "password-change", "ok", "")
	return nil
}

func (a *Authenticator) audit(user, action, outcome, detail string) {
	if a.Audit != nil {
		a.Audit.Record(Event{
			Time:    time.Now(),
			User:    user,
			Action:  action,
			Outcome: outcome,
			Detail:  detail,
		})
	}
	if a.Log != nil && outcome == "failed" {
		a.Log.Warn("authentication failure", "user", user, "action", action, "detail", detail)
	}
}

// dummyHash is a valid argon2id hash of a random value, used to spend the same
// time verifying a password for a user that does not exist. Generated once at
// startup so its cost matches a real verification.
var dummyHash = func() string {
	h, _ := HashPassword("this-is-never-a-real-password-just-for-timing")
	return h
}()
