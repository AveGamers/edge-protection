package auth

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Role is a permission level. There are three deliberately: more roles than a
// team can keep straight is its own security problem.
type Role string

const (
	// RoleViewer sees everything and changes nothing.
	RoleViewer Role = "viewer"
	// RoleEditor changes rules, services and tunnels but not users or node
	// configuration.
	RoleEditor Role = "editor"
	// RoleAdmin can do anything, including manage users.
	RoleAdmin Role = "admin"
)

// rank orders roles so a "requires at least editor" check is a comparison.
func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleEditor:
		return 2
	case RoleAdmin:
		return 3
	default:
		return 0
	}
}

// AtLeast reports whether this role meets or exceeds the required one.
func (r Role) AtLeast(required Role) bool { return r.rank() >= required.rank() && r.rank() > 0 }

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r.rank() > 0 }

// User is a local account. Only the local provider uses the password and TOTP
// fields; for e-mail and OIDC users the identity lives elsewhere and only the
// role is meaningful here.
type User struct {
	Username     string `json:"username"`
	Role         Role   `json:"role"`
	PasswordHash string `json:"passwordHash,omitempty"`
	TOTPSecret   string `json:"totpSecret,omitempty"`

	// Disabled keeps the record but refuses logins, so an account can be
	// suspended without losing its history or its role.
	Disabled bool `json:"disabled,omitempty"`

	// MustChangePassword forces a password change on next login — how a fresh
	// install's default admin is made safe.
	MustChangePassword bool `json:"mustChangePassword,omitempty"`

	// Service marks a machine account (e.g. the MCP adapter). A service account
	// logs in unattended, so it is never forced to change its password and is
	// not allowed to change it itself — only an admin can rotate it. This keeps
	// a credential that lives in a config or environment file stable.
	Service bool `json:"service,omitempty"`

	// OIDC marks an account whose identity lives in the external provider. It has
	// no local password to change, and its role may be re-applied from the IdP's
	// groups on each login.
	OIDC bool `json:"oidc,omitempty"`

	// OIDCSubject binds the account to the IdP's immutable subject. Usernames
	// may come from editable claims, so the subject decides who may sign in.
	OIDCSubject string `json:"oidcSubject,omitempty"`
	OIDCIssuer  string `json:"oidcIssuer,omitempty"`
	// OIDCRelink allows the next login with a matching name to bind this
	// account once. Set for accounts from before subject binding existed (so
	// an upgrade keeps them usable) and by an admin to re-link an account.
	OIDCRelink bool `json:"oidcRelink,omitempty"`

	// SessionEpoch is bumped whenever the credential changes or the account is
	// disabled. Sessions carry the epoch they were issued under, so a session
	// created from an outdated record is rejected even if it raced the change.
	SessionEpoch uint64 `json:"sessionEpoch,omitempty"`

	// ID is random and fixed for the account's lifetime. A deleted and
	// recreated account with the same name gets a new one, so identities
	// derived from it (the Grafana login) are never inherited.
	ID string `json:"id,omitempty"`
}

// ErrUserNotFound is returned by Update for an unknown username.
var ErrUserNotFound = errors.New("auth: no such user")

func randomID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("auth: no randomness: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

func randomEpoch() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("auth: no randomness: " + err.Error())
	}
	return binary.LittleEndian.Uint64(b[:])
}

// errNoAdminLeft guards the invariant that an enabled admin always exists.
var errNoAdminLeft = errors.New("auth: refusing a change that leaves no enabled admin")

// HasTOTP reports whether a second factor is enrolled.
func (u *User) HasTOTP() bool { return u.TOTPSecret != "" }

// UserStore persists local accounts to a JSON file.
//
// A file, not a database: the account set is tiny (a handful of operators), it
// benefits from being human-readable and diffable, and it keeps the control
// plane free of a database dependency for something this small.
type UserStore struct {
	path string
	mu   sync.RWMutex
	//nolint:unused // by-username index rebuilt on every load
	users map[string]*User
}

// LoadUserStore opens or creates the store at path.
func LoadUserStore(path string) (*UserStore, error) {
	s := &UserStore{path: path, users: map[string]*User{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil // fresh install; caller will seed an admin
	}
	if err != nil {
		return nil, fmt.Errorf("auth: reading user store: %w", err)
	}
	var list []*User
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("auth: parsing user store: %w", err)
	}
	migrated := false
	for _, u := range list {
		if u.ID == "" {
			u.ID = randomID()
			// Records without an ID predate subject binding; an unbound OIDC
			// account from then keeps working once, by name, as it did before.
			if u.OIDC && u.OIDCSubject == "" {
				u.OIDCRelink = true
			}
			migrated = true
		}
		s.users[u.Username] = u
	}
	if migrated {
		if err := s.saveLocked(); err != nil {
			return nil, fmt.Errorf("auth: assigning account IDs: %w", err)
		}
	}
	return s, nil
}

// Get returns a copy of a user, or false if absent.
func (s *UserStore) Get(username string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[username]
	if !ok {
		return User{}, false
	}
	return *u, true
}

// List returns all users, sorted, with secrets stripped — safe to serialise to
// an API response.
func (s *UserStore) List() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		safe := *u
		safe.PasswordHash = ""
		safe.TOTPSecret = ""
		out = append(out, safe)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// Put inserts or replaces a user and persists the store.
func (s *UserStore) Put(u User) error {
	if u.Username == "" {
		return errors.New("auth: user needs a username")
	}
	if !u.Role.Valid() {
		return fmt.Errorf("auth: %q is not a valid role", u.Role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceLocked(u)
}

// ErrUserExists is returned by Create when the username is taken.
var ErrUserExists = errors.New("auth: user already exists")

// Create inserts a new user and fails if the name is taken, atomically. It
// returns the stored record, whose SessionEpoch starts at a random value so
// sessions of a deleted account with the same name can never match it.
func (s *UserStore) Create(u User) (User, error) {
	if u.Username == "" {
		return User{}, errors.New("auth: user needs a username")
	}
	if !u.Role.Valid() {
		return User{}, fmt.Errorf("auth: %q is not a valid role", u.Role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[u.Username]; ok {
		return User{}, ErrUserExists
	}
	if err := s.replaceLocked(u); err != nil {
		return User{}, err
	}
	return *s.users[u.Username], nil
}

// Update applies fn to the current record under the store lock, so concurrent
// writers cannot resurrect stale fields (a disable undone by a password change
// that read the record earlier, for example).
func (s *UserStore) Update(username string, fn func(*User) error) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.users[username]
	if !ok {
		return User{}, ErrUserNotFound
	}
	next := *cur
	if err := fn(&next); err != nil {
		return User{}, err
	}
	if next.Username != username {
		return User{}, errors.New("auth: Update cannot rename a user")
	}
	if !next.Role.Valid() {
		return User{}, fmt.Errorf("auth: %q is not a valid role", next.Role)
	}
	if err := s.replaceLocked(next); err != nil {
		return User{}, err
	}
	return next, nil
}

func (s *UserStore) replaceLocked(u User) error {
	before := s.countAdminsLocked()
	prev, existed := s.users[u.Username]
	cp := u
	if !existed {
		cp.SessionEpoch = randomEpoch()
		cp.ID = randomID()
	} else if cp.ID == "" {
		cp.ID = prev.ID
	}
	s.users[u.Username] = &cp
	if before > 0 && s.countAdminsLocked() == 0 {
		if existed {
			s.users[u.Username] = prev
		} else {
			delete(s.users, u.Username)
		}
		return errNoAdminLeft
	}
	if err := s.saveLocked(); err != nil {
		if existed {
			s.users[u.Username] = prev
		} else {
			delete(s.users, u.Username)
		}
		return err
	}
	return nil
}

// Delete removes a user. Removing the last admin is refused: locking every
// administrator out of the box is never what someone meant to do.
func (s *UserStore) Delete(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	u, ok := s.users[username]
	if !ok {
		return nil
	}
	if u.Role == RoleAdmin && s.countAdminsLocked() == 1 {
		return errors.New("auth: refusing to delete the last admin")
	}
	delete(s.users, username)
	return s.saveLocked()
}

// Count returns the number of users.
func (s *UserStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users)
}

func (s *UserStore) countAdminsLocked() int {
	n := 0
	for _, u := range s.users {
		if u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// saveLocked writes the store atomically. Caller holds the write lock.
//
// Atomic because a half-written user file is a locked-out control plane: write
// to a temp file, then rename, so a crash mid-write leaves the old file intact.
func (s *UserStore) saveLocked() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })

	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
