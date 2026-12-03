package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// --- passwords -------------------------------------------------------------

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyPassword("correct horse battery staple", hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("the correct password did not verify")
	}

	wrong, err := VerifyPassword("Correct Horse Battery Staple", hash)
	if err != nil {
		t.Fatal(err)
	}
	if wrong {
		t.Error("a wrong password verified")
	}
}

func TestHashesAreSalted(t *testing.T) {
	// Two hashes of the same password must differ, or a leaked store reveals
	// which users share a password.
	a, _ := HashPassword("same")
	b, _ := HashPassword("same")
	if a == b {
		t.Error("two hashes of the same password are identical; salting is broken")
	}
}

func TestEmptyPasswordRefused(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Error("hashing an empty password should be refused")
	}
}

func TestVerifyRejectsGarbageHash(t *testing.T) {
	for _, bad := range []string{"", "plaintext", "$argon2id$broken", "$scrypt$v=19$..."} {
		if _, err := VerifyPassword("x", bad); err == nil {
			t.Errorf("VerifyPassword accepted a malformed hash %q", bad)
		}
	}
}

// --- TOTP ------------------------------------------------------------------

func TestTOTPEnrollAndVerify(t *testing.T) {
	enroll, err := GenerateTOTP("alice")
	if err != nil {
		t.Fatal(err)
	}
	if enroll.Secret == "" {
		t.Fatal("empty TOTP secret")
	}
	if !strings.HasPrefix(enroll.QRCodePNG, "data:image/png;base64,") {
		t.Error("QR code is not a PNG data URI")
	}

	// A code generated from the same secret must verify.
	code, err := totp.GenerateCode(enroll.Secret, timeNow())
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(code, enroll.Secret) {
		t.Error("a freshly generated TOTP code did not verify")
	}
	if VerifyTOTP("000000", enroll.Secret) && code != "000000" {
		t.Error("an arbitrary code verified")
	}
}

// TestTOTPEnrollmentJSONFields guards the wire contract with the web client: the
// enrollment must serialise as secret/qrCode/uri. Without the JSON tags Go emits
// Secret/QRCodePNG/URI, which the client does not read — the bug that made the
// QR code show up blank.
func TestTOTPEnrollmentJSONFields(t *testing.T) {
	enroll, err := GenerateTOTP("alice")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(enroll)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"secret", "qrCode", "uri"} {
		if _, ok := m[key]; !ok {
			t.Errorf("enrollment JSON missing %q; got keys %v", key, keysOf(m))
		}
	}
	if qr, _ := m["qrCode"].(string); !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Errorf("qrCode is not a PNG data URI: %q", qr)
	}
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestTOTPToleratesClockSkew(t *testing.T) {
	enroll, _ := GenerateTOTP("bob")
	// A code from the previous 30s window must still work — phones drift.
	prev, err := totp.GenerateCode(enroll.Secret, timeNow().Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(prev, enroll.Secret) {
		t.Error("a code from one step ago was rejected; skew tolerance is too tight")
	}
}

// --- sessions --------------------------------------------------------------

func TestSessionCreateAndLookup(t *testing.T) {
	s := NewSessionStore(SessionConfig{})
	token, err := s.Create("alice", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := s.Lookup(token)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Username != "alice" || sess.Role != RoleAdmin {
		t.Errorf("session has wrong identity: %+v", sess)
	}
}

func TestSessionTokenIsNotStored(t *testing.T) {
	// The raw token must never be a key or value in the store — only its hash.
	// A dumped store must not yield replayable tokens.
	s := NewSessionStore(SessionConfig{})
	token, _ := s.Create("alice", RoleViewer)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, present := s.sessions[token]; present {
		t.Fatal("the raw token is a key in the store")
	}
	if _, present := s.sessions[hashToken(token)]; !present {
		t.Fatal("the token hash is not the key")
	}
}

func TestUnknownTokenRejected(t *testing.T) {
	s := NewSessionStore(SessionConfig{})
	if _, err := s.Lookup("not-a-real-token"); err != ErrNoSession {
		t.Errorf("expected ErrNoSession, got %v", err)
	}
	if _, err := s.Lookup(""); err != ErrNoSession {
		t.Errorf("empty token: expected ErrNoSession, got %v", err)
	}
}

func TestSessionIdleTimeout(t *testing.T) {
	restore := timeNow
	defer func() { timeNow = restore }()

	now := time.Now()
	timeNow = func() time.Time { return now }

	s := NewSessionStore(SessionConfig{AbsoluteTTL: time.Hour, IdleTTL: 10 * time.Minute})
	token, _ := s.Create("alice", RoleEditor)

	// Just inside the idle window: fine.
	now = now.Add(9 * time.Minute)
	if _, err := s.Lookup(token); err != nil {
		t.Fatalf("session expired too early: %v", err)
	}
	// Lookup refreshed LastSeen, so another 9 minutes is still fine.
	now = now.Add(9 * time.Minute)
	if _, err := s.Lookup(token); err != nil {
		t.Fatalf("activity did not refresh the idle timer: %v", err)
	}
	// Now leave it untouched past the idle window.
	now = now.Add(11 * time.Minute)
	if _, err := s.Lookup(token); err != ErrSessionExpired {
		t.Errorf("idle session should have expired, got %v", err)
	}
}

func TestSessionAbsoluteTimeout(t *testing.T) {
	restore := timeNow
	defer func() { timeNow = restore }()
	now := time.Now()
	timeNow = func() time.Time { return now }

	s := NewSessionStore(SessionConfig{AbsoluteTTL: 30 * time.Minute, IdleTTL: 30 * time.Minute})
	token, _ := s.Create("alice", RoleAdmin)

	// Keep it active, but past the absolute cap — a stolen token must not live
	// forever just because it is used. Whichever Lookup crosses the cap expires
	// and deletes it, so a later Lookup may report it gone rather than expired;
	// both mean "no longer valid", which is the property under test.
	for i := 0; i < 10; i++ {
		now = now.Add(5 * time.Minute)
		_, _ = s.Lookup(token)
	}
	if _, err := s.Lookup(token); err == nil {
		t.Error("session outlived its absolute TTL")
	}
}

func TestDestroyUserEndsAllTheirSessions(t *testing.T) {
	// A password change must be able to invalidate every existing session, so
	// a compromised one cannot outlive the credential.
	s := NewSessionStore(SessionConfig{})
	t1, _ := s.Create("alice", RoleAdmin)
	t2, _ := s.Create("alice", RoleAdmin)
	other, _ := s.Create("bob", RoleViewer)

	if n := s.DestroyUser("alice"); n != 2 {
		t.Errorf("destroyed %d sessions, want 2", n)
	}
	if _, err := s.Lookup(t1); err == nil {
		t.Error("alice session 1 survived")
	}
	if _, err := s.Lookup(t2); err == nil {
		t.Error("alice session 2 survived")
	}
	if _, err := s.Lookup(other); err != nil {
		t.Error("bob's session was wrongly destroyed")
	}
}

// --- roles -----------------------------------------------------------------

func TestRoleHierarchy(t *testing.T) {
	if !RoleAdmin.AtLeast(RoleEditor) || !RoleAdmin.AtLeast(RoleViewer) {
		t.Error("admin should outrank editor and viewer")
	}
	if !RoleEditor.AtLeast(RoleViewer) {
		t.Error("editor should outrank viewer")
	}
	if RoleViewer.AtLeast(RoleEditor) {
		t.Error("viewer must not meet editor")
	}
	if Role("nonsense").AtLeast(RoleViewer) {
		t.Error("an unknown role must not meet any requirement")
	}
}

// --- user store ------------------------------------------------------------

func TestUserStorePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := LoadUserStore(path)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := HashPassword("secret")
	if err := s.Put(User{Username: "alice", Role: RoleAdmin, PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}

	// Reload from disk: the account must survive.
	s2, err := LoadUserStore(path)
	if err != nil {
		t.Fatal(err)
	}
	u, ok := s2.Get("alice")
	if !ok || u.Role != RoleAdmin || u.PasswordHash != hash {
		t.Errorf("user did not round-trip through disk: %+v ok=%v", u, ok)
	}
}

func TestListStripsSecrets(t *testing.T) {
	// The user list feeds an API response; it must never carry password hashes
	// or TOTP secrets.
	s, _ := LoadUserStore(filepath.Join(t.TempDir(), "u.json"))
	hash, _ := HashPassword("secret")
	_ = s.Put(User{Username: "alice", Role: RoleAdmin, PasswordHash: hash, TOTPSecret: "SECRET"})

	for _, u := range s.List() {
		if u.PasswordHash != "" || u.TOTPSecret != "" {
			t.Error("List leaked a secret")
		}
	}
}

func TestCannotDeleteLastAdmin(t *testing.T) {
	// Locking every admin out of the box is never intended.
	s, _ := LoadUserStore(filepath.Join(t.TempDir(), "u.json"))
	_ = s.Put(User{Username: "root", Role: RoleAdmin, PasswordHash: "x"})

	if err := s.Delete("root"); err == nil {
		t.Fatal("deleting the last admin should be refused")
	}

	// With a second admin, deletion is allowed.
	_ = s.Put(User{Username: "root2", Role: RoleAdmin, PasswordHash: "x"})
	if err := s.Delete("root"); err != nil {
		t.Errorf("deleting one of two admins should be allowed: %v", err)
	}
}

func TestPutRejectsInvalidRole(t *testing.T) {
	s, _ := LoadUserStore(filepath.Join(t.TempDir(), "u.json"))
	if err := s.Put(User{Username: "x", Role: "superuser"}); err == nil {
		t.Error("an invalid role should be rejected")
	}
}

// --- authenticator ---------------------------------------------------------

func newAuth(t *testing.T) *Authenticator {
	t.Helper()
	users, _ := LoadUserStore(filepath.Join(t.TempDir(), "users.json"))
	hash, _ := HashPassword("hunter2")
	_ = users.Put(User{Username: "alice", Role: RoleAdmin, PasswordHash: hash})
	return &Authenticator{
		Provider: ProviderLocal,
		Users:    users,
		Sessions: NewSessionStore(SessionConfig{}),
	}
}

func TestLoginHappyPath(t *testing.T) {
	a := newAuth(t)
	res, u, err := a.AuthenticateLocal("alice", "hunter2", "")
	if err != nil || res != LoginOK {
		t.Fatalf("login failed: res=%v err=%v", res, err)
	}
	token, err := a.IssueSession(u)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sessions.Lookup(token); err != nil {
		t.Errorf("issued session does not validate: %v", err)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	a := newAuth(t)
	res, _, err := a.AuthenticateLocal("alice", "wrong", "")
	if res != LoginFailed || err != ErrBadCredentials {
		t.Errorf("res=%v err=%v, want LoginFailed/ErrBadCredentials", res, err)
	}
}

func TestUnknownUserLooksLikeWrongPassword(t *testing.T) {
	// Username enumeration defence: a missing user and a wrong password return
	// the same error, so an attacker cannot tell which usernames exist.
	a := newAuth(t)
	_, _, err1 := a.AuthenticateLocal("nobody", "whatever", "")
	_, _, err2 := a.AuthenticateLocal("alice", "wrong", "")
	if err1 != err2 {
		t.Errorf("missing user (%v) and wrong password (%v) give different errors", err1, err2)
	}
}

func TestLoginRequiresTOTPWhenEnrolled(t *testing.T) {
	a := newAuth(t)
	u, _ := a.Users.Get("alice")
	enroll, _ := GenerateTOTP("alice")
	u.TOTPSecret = enroll.Secret
	_ = a.Users.Put(u)

	// Right password, no code: prompted for the second factor, not logged in.
	res, _, err := a.AuthenticateLocal("alice", "hunter2", "")
	if res != LoginNeedTOTP || err != ErrTOTPRequired {
		t.Fatalf("res=%v err=%v, want LoginNeedTOTP", res, err)
	}
	// Wrong code: rejected.
	if res, _, _ := a.AuthenticateLocal("alice", "hunter2", "000000"); res == LoginOK {
		t.Error("login succeeded with a wrong TOTP code")
	}
	// Right code: in.
	code, _ := totp.GenerateCode(enroll.Secret, timeNow())
	if res, _, err := a.AuthenticateLocal("alice", "hunter2", code); res != LoginOK || err != nil {
		t.Errorf("valid TOTP rejected: res=%v err=%v", res, err)
	}
}

func TestDisabledAccountCannotLogIn(t *testing.T) {
	a := newAuth(t)
	_ = a.Users.Put(User{Username: "backup-admin", Role: RoleAdmin})
	u, _ := a.Users.Get("alice")
	u.Disabled = true
	if err := a.Users.Put(u); err != nil {
		t.Fatal(err)
	}
	if res, _, _ := a.AuthenticateLocal("alice", "hunter2", ""); res != LoginFailed {
		t.Error("a disabled account logged in")
	}
}

func TestStoreRefusesRemovingLastEnabledAdmin(t *testing.T) {
	a := newAuth(t)
	if _, err := a.Users.Update("alice", func(u *User) error { u.Disabled = true; return nil }); err == nil {
		t.Fatal("disabling the only admin must be refused")
	}
	if u, _ := a.Users.Get("alice"); u.Disabled {
		t.Fatal("a refused update must not change the stored record")
	}
}

func TestPasswordChangeInvalidatesOlderSessions(t *testing.T) {
	a := newAuth(t)
	u, _ := a.Users.Get("alice")
	token, err := a.IssueSession(u) // issued from the record as read before the change
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ChangePassword("alice", "a-brand-new-password"); err != nil {
		t.Fatal(err)
	}
	stale, _ := a.Sessions.CreateAt("alice", RoleAdmin, u.SessionEpoch) // a login that raced the change
	if _, _, err := a.ResolveSession(token); err == nil {
		t.Fatal("a session from before the password change must be rejected")
	}
	if _, _, err := a.ResolveSession(stale); err == nil {
		t.Fatal("a session issued from a stale record must be rejected")
	}
}

func TestChangePasswordEndsSessions(t *testing.T) {
	a := newAuth(t)
	_, u, _ := a.AuthenticateLocal("alice", "hunter2", "")
	token, _ := a.IssueSession(u)

	if err := a.ChangePassword("alice", "new-better-password"); err != nil {
		t.Fatal(err)
	}
	// The old session must be gone.
	if _, err := a.Sessions.Lookup(token); err == nil {
		t.Error("changing the password left an old session alive")
	}
	// The new password works, the old does not.
	if res, _, _ := a.AuthenticateLocal("alice", "new-better-password", ""); res != LoginOK {
		t.Error("new password does not work")
	}
	if res, _, _ := a.AuthenticateLocal("alice", "hunter2", ""); res == LoginOK {
		t.Error("old password still works")
	}
}

// --- audit -----------------------------------------------------------------

func TestAuditRecordsAndReadsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := OpenAuditLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	for i := 0; i < 3; i++ {
		log.Record(Event{User: "alice", Action: "block", Outcome: "ok", Target: "1.2.3.4"})
	}
	recent := log.Recent(10)
	if len(recent) != 3 {
		t.Fatalf("got %d events, want 3", len(recent))
	}
	// Newest first.
	if recent[0].Action != "block" {
		t.Errorf("unexpected event: %+v", recent[0])
	}

	// It must be on disk as JSON lines too.
	data, _ := os.ReadFile(path)
	if lines := strings.Count(string(data), "\n"); lines != 3 {
		t.Errorf("expected 3 lines on disk, got %d", lines)
	}
}

func TestAuditRingIsBounded(t *testing.T) {
	log, _ := OpenAuditLog(filepath.Join(t.TempDir(), "a.jsonl"), 5)
	defer log.Close()
	for i := 0; i < 100; i++ {
		log.Record(Event{Action: "x"})
	}
	if got := len(log.Recent(1000)); got != 5 {
		t.Errorf("ring held %d events, cap is 5", got)
	}
}

func TestAuditNilIsSafe(t *testing.T) {
	// The authenticator may run without an audit log; recording must be a
	// no-op, never a panic.
	var log *AuditLog
	log.Record(Event{Action: "x"})
}

func TestTOTPCodeCannotBeReplayed(t *testing.T) {
	enroll, err := GenerateTOTP("alice")
	if err != nil {
		t.Fatal(err)
	}
	a := &Authenticator{}
	code, _ := totp.GenerateCode(enroll.Secret, timeNow())
	if !a.ConsumeTOTP("alice", code, enroll.Secret) {
		t.Fatal("first use of a valid code must pass")
	}
	if a.ConsumeTOTP("alice", code, enroll.Secret) {
		t.Fatal("a code must not be accepted twice")
	}
	if a.ConsumeTOTP("alice", " "+code, enroll.Secret) {
		t.Fatal("a padded variant of a used code must not be accepted")
	}
}

func TestOIDCAccountRejectsLocalPassword(t *testing.T) {
	a := newAuth(t)
	h, _ := HashPassword("leftover-password")
	_ = a.Users.Put(User{Username: "sso", Role: RoleViewer, OIDC: true, PasswordHash: h})
	if res, _, _ := a.AuthenticateLocal("sso", "leftover-password", ""); res != LoginFailed {
		t.Fatal("an OIDC account must never sign in with a local password")
	}
}

func TestCreateRefusesExistingNameAndRandomisesEpoch(t *testing.T) {
	a := newAuth(t)
	if _, err := a.Users.Create(User{Username: "alice", Role: RoleViewer}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("want ErrUserExists, got %v", err)
	}
	u1, err := a.Users.Create(User{Username: "bob", Role: RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	stale, _ := a.IssueSession(u1)
	_ = a.Users.Delete("bob")
	u2, _ := a.Users.Create(User{Username: "bob", Role: RoleViewer})
	if u1.SessionEpoch == u2.SessionEpoch {
		t.Fatal("a recreated account must not inherit the old epoch")
	}
	if _, _, err := a.ResolveSession(stale); err == nil {
		t.Fatal("a session of the deleted account must not resolve to the new one")
	}
}

func TestChangePasswordAtRefusesChangedAccount(t *testing.T) {
	a := newAuth(t)
	epoch, ok := a.VerifyCurrentPassword("alice", "hunter2")
	if !ok {
		t.Fatal("current password must verify")
	}
	if err := a.ChangePassword("alice", "admin-reset-password"); err != nil { // concurrent admin reset
		t.Fatal(err)
	}
	if err := a.ChangePasswordAt("alice", "self-chosen-password", epoch); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("a self-service change verified before a reset must be refused, got %v", err)
	}
}

func TestVerifyTOTPRejectsPaddedCodes(t *testing.T) {
	enroll, _ := GenerateTOTP("alice")
	code, _ := totp.GenerateCode(enroll.Secret, timeNow())
	for _, c := range []string{" " + code, code + "\n", "0" + code} {
		if VerifyTOTP(c, enroll.Secret) {
			t.Errorf("VerifyTOTP accepted %q", c)
		}
	}
}

func TestRecreatedAccountGetsNewID(t *testing.T) {
	a := newAuth(t)
	first, _ := a.Users.Create(User{Username: "kim", Role: RoleViewer})
	_ = a.Users.Delete("kim")
	second, _ := a.Users.Create(User{Username: "kim", Role: RoleViewer})
	if first.ID == "" || first.ID == second.ID {
		t.Fatalf("recreated account must get a fresh ID: %q vs %q", first.ID, second.ID)
	}
	updated, _ := a.Users.Update("kim", func(u *User) error { u.Role = RoleEditor; return nil })
	if updated.ID != second.ID {
		t.Fatal("an update must keep the account ID")
	}
}

func TestSessionsSurviveSaveLoadOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	a := NewSessionStore(SessionConfig{})
	tok, err := a.CreateAt("alice", RoleAdmin, 7)
	if err != nil {
		t.Fatal(err)
	}
	gone, _ := a.Create("bob", RoleViewer)
	a.Destroy(gone)
	if err := a.Save(path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved file: %v %v", fi, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), tok) {
		t.Fatal("the raw token must never be written")
	}

	b := NewSessionStore(SessionConfig{})
	if err := b.Load(path); err != nil {
		t.Fatal(err)
	}
	sess, err := b.Lookup(tok)
	if err != nil || sess.Username != "alice" || sess.Epoch != 7 || sess.CSRFToken == "" {
		t.Fatalf("restored session: %+v %v", sess, err)
	}
	if _, err := b.Lookup(gone); err == nil {
		t.Fatal("a destroyed session came back")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file must be consumed on load, so a crash cannot resurrect sessions")
	}
	if err := NewSessionStore(SessionConfig{}).Load(path); err != nil {
		t.Fatalf("missing file must not be an error: %v", err)
	}
}

func TestLoadDropsExpiredSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	a := NewSessionStore(SessionConfig{})
	tok, _ := a.Create("alice", RoleAdmin)
	if err := a.Save(path); err != nil {
		t.Fatal(err)
	}
	defer func(orig func() time.Time) { timeNow = orig }(timeNow)
	later := time.Now().Add(DefaultIdleTTL + time.Minute)
	timeNow = func() time.Time { return later }
	b := NewSessionStore(SessionConfig{})
	if err := b.Load(path); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Lookup(tok); err == nil {
		t.Fatal("an idle-expired session must not be restored")
	}
}
