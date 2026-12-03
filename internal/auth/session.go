package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// timeNow is overridable so time-dependent logic (session expiry, TOTP) can be
// tested without sleeping.
var timeNow = time.Now

// Errors from the session store.
var (
	ErrNoSession      = errors.New("auth: no such session")
	ErrSessionExpired = errors.New("auth: session expired")
)

// Session is a logged-in user's server-side state.
//
// Only the token's hash is stored, never the token itself. If the session
// store is ever dumped — a backup, a memory scrape — the tokens in it cannot be
// replayed, the same reason password hashes are stored rather than passwords.
type Session struct {
	Username  string
	Role      Role
	CreatedAt time.Time
	ExpiresAt time.Time

	// LastSeen supports idle timeout separately from absolute lifetime.
	LastSeen time.Time

	// CSRFToken is required in a header on state-changing requests. The
	// session cookie alone is not enough: it rides along on any request the
	// browser makes, so a cross-site form could trigger a mutation. A token
	// the attacker cannot read closes that.
	CSRFToken string

	// Epoch is the user's SessionEpoch at issue time.
	Epoch uint64
}

// SessionStore holds active sessions in memory.
//
// Save and Load carry them across a planned restart (an update): edged saves
// on shutdown, and Load deletes the file as it reads it, so after a crash
// nobody stays signed in and a logout can never be resurrected from disk.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[string]*Session // key: token hash

	absoluteTTL time.Duration
	idleTTL     time.Duration
}

// SessionConfig tunes lifetimes.
type SessionConfig struct {
	// AbsoluteTTL caps how long a session may live regardless of activity, so
	// a stolen token cannot be used forever.
	AbsoluteTTL time.Duration

	// IdleTTL logs out a session left untouched this long. Shorter than
	// AbsoluteTTL; this is what protects an unlocked, unattended browser.
	IdleTTL time.Duration
}

// Defaults balance security against not nagging an operator mid-task.
const (
	DefaultAbsoluteTTL = 12 * time.Hour
	DefaultIdleTTL     = 1 * time.Hour
)

// NewSessionStore builds a store with the given lifetimes, or sensible
// defaults for the zero values.
func NewSessionStore(cfg SessionConfig) *SessionStore {
	if cfg.AbsoluteTTL <= 0 {
		cfg.AbsoluteTTL = DefaultAbsoluteTTL
	}
	if cfg.IdleTTL <= 0 || cfg.IdleTTL > cfg.AbsoluteTTL {
		cfg.IdleTTL = DefaultIdleTTL
	}
	return &SessionStore{
		sessions:    make(map[string]*Session),
		absoluteTTL: cfg.AbsoluteTTL,
		idleTTL:     cfg.IdleTTL,
	}
}

// Create issues a new session and returns the opaque token the client stores in
// its cookie. The token is shown to the caller exactly once; the store keeps
// only its hash.
func (s *SessionStore) Create(username string, role Role) (token string, err error) {
	return s.CreateAt(username, role, 0)
}

// CreateAt is Create for a user at the given session epoch.
func (s *SessionStore) CreateAt(username string, role Role, epoch uint64) (token string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)

	csrf := make([]byte, 32)
	if _, err := rand.Read(csrf); err != nil {
		return "", err
	}

	now := timeNow()
	s.mu.Lock()
	s.sessions[hashToken(token)] = &Session{
		Username:  username,
		Role:      role,
		CreatedAt: now,
		ExpiresAt: now.Add(s.absoluteTTL),
		LastSeen:  now,
		CSRFToken: base64.RawURLEncoding.EncodeToString(csrf),
		Epoch:     epoch,
	}
	s.mu.Unlock()
	return token, nil
}

// Lookup validates a token and returns its session, refreshing LastSeen.
//
// Expiry is enforced here, in the data path, so a session that has aged out
// stops working immediately even before the janitor removes it.
func (s *SessionStore) Lookup(token string) (*Session, error) {
	if token == "" {
		return nil, ErrNoSession
	}
	key := hashToken(token)

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[key]
	if !ok {
		return nil, ErrNoSession
	}

	now := timeNow()
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > s.idleTTL {
		delete(s.sessions, key)
		return nil, ErrSessionExpired
	}
	sess.LastSeen = now

	// Return a copy so a caller cannot mutate the stored session under the lock.
	cp := *sess
	return &cp, nil
}

// Destroy ends a session (logout). Destroying an unknown token is not an error.
func (s *SessionStore) Destroy(token string) {
	s.mu.Lock()
	delete(s.sessions, hashToken(token))
	s.mu.Unlock()
}

// DestroyUser ends every session belonging to a user — used when their
// password changes or their account is disabled, so a compromised session
// cannot outlive the credential it was born from.
func (s *SessionStore) DestroyUser(username string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, sess := range s.sessions {
		if sess.Username == username {
			delete(s.sessions, k)
			n++
		}
	}
	return n
}

// Reap removes expired sessions. Meant for a periodic sweep; expiry is already
// enforced on Lookup, so this only reclaims memory.
func (s *SessionStore) Reap() int {
	now := timeNow()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, sess := range s.sessions {
		if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > s.idleTTL {
			delete(s.sessions, k)
			n++
		}
	}
	return n
}

// Count returns the number of active sessions.
func (s *SessionStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// AbsoluteTTL is the maximum session lifetime, used to set the cookie MaxAge so
// the browser drops the cookie around when the server would reject it anyway.
func (s *SessionStore) AbsoluteTTL() time.Duration { return s.absoluteTTL }

// hashToken maps a session token to its storage key. SHA-256 is right here:
// the token is a 256-bit random value, so it needs no slow hash — it cannot be
// guessed or brute-forced — and a fast hash keeps Lookup cheap on the hot path.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two secrets without leaking their relationship
// through timing. Exposed for handlers comparing, say, a CSRF token.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Save writes the live sessions (token hashes, never tokens) to path, mode 0600.
func (s *SessionStore) Save(path string) error {
	s.Reap()
	s.mu.Lock()
	data, err := json.Marshal(s.sessions)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sessions-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load restores sessions saved by Save and deletes the file, so it is used once.
// Expired sessions are dropped; a missing file is not an error.
func (s *SessionStore) Load(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	var saved map[string]*Session
	if err := json.Unmarshal(data, &saved); err != nil {
		return err
	}
	s.mu.Lock()
	for k, v := range saved {
		if v != nil {
			s.sessions[k] = v
		}
	}
	s.mu.Unlock()
	s.Reap()
	return nil
}
