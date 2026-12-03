package proposals

import (
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeEnforcer records what it was told to block and unblock.
type fakeEnforcer struct {
	mu       sync.Mutex
	blocked  map[string]time.Duration
	unblock  []string
	failNext bool
}

func newFake() *fakeEnforcer { return &fakeEnforcer{blocked: map[string]time.Duration{}} }

func (f *fakeEnforcer) Block(p netip.Prefix, ttl time.Duration, _ uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		f.failNext = false
		return errFake
	}
	f.blocked[p.String()] = ttl
	return nil
}

func (f *fakeEnforcer) Unblock(p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unblock = append(f.unblock, p.String())
	delete(f.blocked, p.String())
	return nil
}

var errFake = &fakeErr{}

type fakeErr struct{}

func (*fakeErr) Error() string { return "fake enforcer failure" }

func cand(id, ip string) Candidate {
	return Candidate{
		ID:       id,
		Kind:     "high-drop-source",
		Severity: "critical",
		Prefix:   netip.MustParsePrefix(ip + "/32"),
		TTL:      time.Hour,
		Reason:   "high-drop",
		Summary:  "test",
		Evidence: map[string]any{"packets": 1000},
	}
}

func newStore(t *testing.T, f Enforcer, opts func(*Options)) *Store {
	t.Helper()
	o := Options{
		Path:     filepath.Join(t.TempDir(), "proposals.json"),
		Enforcer: f,
		Now:      func() time.Time { return t0 },
	}
	if opts != nil {
		opts(&o)
	}
	s, err := Load(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestUpsertThenApprove(t *testing.T) {
	f := newFake()
	s := newStore(t, f, nil)

	p, created, err := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if err != nil || !created {
		t.Fatalf("expected new proposal, created=%v err=%v", created, err)
	}
	if p.State != StatePending {
		t.Fatalf("new proposal should be pending, got %s", p.State)
	}
	if len(f.blocked) != 0 {
		t.Fatal("nothing must be blocked before approval")
	}

	got, err := s.Approve(p.ID, "jonas")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateApplied || got.DecidedBy != "jonas" {
		t.Fatalf("approved proposal wrong: %+v", got)
	}
	if _, ok := f.blocked["203.0.113.7/32"]; !ok {
		t.Fatal("approval must push the block to the enforcer")
	}

	// Rollback removes it again.
	got, err = s.Rollback(p.ID, "jonas")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateRolledBack {
		t.Fatalf("expected rolled_back, got %s", got.State)
	}
	if _, ok := f.blocked["203.0.113.7/32"]; ok {
		t.Fatal("rollback must remove the block")
	}
}

func TestNeverBlockGuard(t *testing.T) {
	f := newFake()
	s := newStore(t, f, func(o *Options) {
		o.NeverBlock = []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}
	})
	_, _, err := s.Upsert(cand("high:10.200.0.2", "10.200.0.2"))
	if err != ErrExempt {
		t.Fatalf("exempt target must be refused with ErrExempt, got %v", err)
	}
	if len(s.List()) != 0 {
		t.Fatal("an exempt candidate must not be stored at all")
	}
	if len(f.blocked) != 0 {
		t.Fatal("nothing exempt may ever reach the enforcer")
	}
}

func TestAutoApplyOnlyForOptedKind(t *testing.T) {
	f := newFake()
	s := newStore(t, f, func(o *Options) {
		o.AutoApply = map[string]bool{"syn-flood-source": true}
	})

	// high-drop is not opted in → stays pending.
	p, _, _ := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if p.State != StatePending {
		t.Fatalf("non-opted kind must stay pending, got %s", p.State)
	}

	// syn-flood is opted in → auto-applied.
	syn := cand("syn:203.0.113.8", "203.0.113.8")
	syn.Kind = "syn-flood-source"
	p2, _, _ := s.Upsert(syn)
	if p2.State != StateApplied || p2.DecidedBy != "auto" {
		t.Fatalf("opted kind must auto-apply, got %+v", p2)
	}
	if _, ok := f.blocked["203.0.113.8/32"]; !ok {
		t.Fatal("auto-applied proposal must reach the enforcer")
	}
}

func TestRejectCooldownSuppressesReproposal(t *testing.T) {
	f := newFake()
	now := t0
	s := newStore(t, f, func(o *Options) {
		o.RejectCooldown = time.Hour
		o.Now = func() time.Time { return now }
	})
	p, _, _ := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if _, err := s.Reject(p.ID, "jonas", "false positive"); err != nil {
		t.Fatal(err)
	}
	// Same candidate again within cooldown → not revived.
	got, created, _ := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if created || got.State != StateRejected {
		t.Fatalf("within cooldown the rejection must stand, got created=%v state=%s", created, got.State)
	}
	// After cooldown → revived as pending.
	now = now.Add(2 * time.Hour)
	got, created, _ = s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if !created || got.State != StatePending {
		t.Fatalf("after cooldown it should re-propose, got created=%v state=%s", created, got.State)
	}
}

func TestAppliedBlockExpiresAfterTTL(t *testing.T) {
	f := newFake()
	now := t0
	s := newStore(t, f, func(o *Options) {
		o.Now = func() time.Time { return now }
	})
	p, _, _ := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if _, err := s.Approve(p.ID, "jonas"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour) // TTL was 1h
	list := s.List()
	if len(list) != 1 || list[0].State != StateExpired {
		t.Fatalf("applied block past TTL should read as expired, got %+v", list)
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	f := newFake()
	path := filepath.Join(t.TempDir(), "p.json")
	s, _ := Load(Options{Path: path, Enforcer: f, Now: func() time.Time { return t0 }})
	p, _, _ := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	if _, err := s.Approve(p.ID, "jonas"); err != nil {
		t.Fatal(err)
	}
	// Reopen and confirm state survived.
	s2, err := Load(Options{Path: path, Enforcer: f, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Get(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateApplied || time.Duration(got.TTL) != time.Hour {
		t.Fatalf("state did not survive reload: %+v", got)
	}
}

func TestWrongStateTransitions(t *testing.T) {
	f := newFake()
	s := newStore(t, f, nil)
	p, _, _ := s.Upsert(cand("high:203.0.113.7", "203.0.113.7"))
	// Cannot roll back something not applied.
	if _, err := s.Rollback(p.ID, "x"); err != ErrWrongState {
		t.Fatalf("rollback of pending should be ErrWrongState, got %v", err)
	}
	// Approve, then a second approve must fail.
	if _, err := s.Approve(p.ID, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(p.ID, "x"); err != ErrWrongState {
		t.Fatalf("double approve should be ErrWrongState, got %v", err)
	}
}

func TestLiveNeverBlockListIsHonoured(t *testing.T) {
	f := newFake()
	var live []netip.Prefix
	s := newStore(t, f, func(o *Options) {
		o.NeverBlockFunc = func() []netip.Prefix { return live }
	})
	live = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} // configured after startup
	if _, _, err := s.Upsert(cand("high:198.51.100.9", "198.51.100.9")); err != ErrExempt {
		t.Fatalf("a range protected after startup must be refused, got %v", err)
	}
}
