package proposals

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Errors callers distinguish.
var (
	ErrNotFound   = errors.New("proposal not found")
	ErrWrongState = errors.New("proposal is not in a state that allows this")
	ErrExempt     = errors.New("target is on the never-block list")
	ErrNoEnforcer = errors.New("no enforcer configured")
)

// Options configures a Store.
type Options struct {
	// Path is the JSON file the store persists to.
	Path string
	// Enforcer applies and rolls back actions. May be nil in read-only contexts
	// (tests, a control plane with no filter attached), in which case Apply and
	// Rollback fail cleanly rather than pretending to work.
	Enforcer Enforcer
	// NeverBlock lists prefixes that must never be blocked, whatever the
	// evidence — the node's own addresses, the tunnel peer, the admin's network.
	// A candidate hitting one of these is dropped at the door, so an exempt
	// address can never even become a pending proposal.
	NeverBlock []netip.Prefix
	// NeverBlockFunc adds a live list, evaluated on every check, so ranges
	// configured after startup are protected too.
	NeverBlockFunc func() []netip.Prefix
	// AutoApply names the finding kinds the store may apply without a human,
	// keyed by kind. Absent or false means semi-automatic: the proposal waits
	// for approval. Default (nil map) is fully semi-automatic — the safe stance
	// for a production node.
	AutoApply map[string]bool
	// RejectCooldown is how long a rejected proposal suppresses re-proposal of
	// the same source and kind, so declining an alert is not undone by the next
	// window. Zero uses a sensible default.
	RejectCooldown time.Duration
	// Retention is how long terminal proposals are kept for audit before being
	// pruned. Zero uses a sensible default.
	Retention time.Duration
	// Now is the clock, injectable for tests. Nil uses time.Now.
	Now func() time.Time
}

// Store holds proposals and persists them. Safe for concurrent use.
type Store struct {
	opts Options
	mu   sync.Mutex
	byID map[string]*Proposal
}

// SetAutoApply swaps the autonomy policy at runtime. The posture control calls
// this when the operator changes protection level, so raising to "enforced" or
// "aggressive" starts auto-applying without a restart. Keys are finding kinds;
// the "*" wildcard opts every kind in.
func (s *Store) SetAutoApply(kinds map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.AutoApply = kinds
}

// Load opens the store at opts.Path, reading any existing proposals.
func Load(opts Options) (*Store, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.RejectCooldown <= 0 {
		opts.RejectCooldown = time.Hour
	}
	if opts.Retention <= 0 {
		opts.Retention = 7 * 24 * time.Hour
	}
	s := &Store{opts: opts, byID: make(map[string]*Proposal)}

	data, err := os.ReadFile(opts.Path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("proposals: reading store: %w", err)
	}
	var list []*Proposal
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("proposals: parsing store: %w", err)
	}
	for _, p := range list {
		s.byID[p.ID] = p
	}
	return s, nil
}

func (s *Store) now() time.Time { return s.opts.Now() }

// exempt reports whether a prefix is covered by the never-block list.
func (s *Store) exempt(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	never := s.opts.NeverBlock
	if s.opts.NeverBlockFunc != nil {
		never = append(append([]netip.Prefix(nil), never...), s.opts.NeverBlockFunc()...)
	}
	for _, nb := range never {
		if nb.Overlaps(prefix) || nb.Contains(addr) {
			return true
		}
	}
	return false
}

// Upsert files a candidate as a proposal, or refreshes the existing one. It
// returns the proposal and whether it was newly created. Candidates targeting an
// exempt prefix are refused with ErrExempt and never stored.
//
// This is the analyzer's entry point and is called every window, so its job is
// as much to *not* create noise as to create proposals: an already-open proposal
// for the same source is refreshed, a recently-rejected one is left alone.
func (s *Store) Upsert(c Candidate) (*Proposal, bool, error) {
	if s.exempt(c.Prefix) {
		return nil, false, ErrExempt
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if p, ok := s.byID[c.ID]; ok {
		switch {
		case p.open():
			// Still pending or already enforced — just refresh the evidence and
			// note we saw the source again.
			p.Severity = c.Severity
			p.Summary = c.Summary
			p.Evidence = c.Evidence
			p.LastSeen = now
			p.Seen++
			p.Updated = now
			if err := s.save(); err != nil {
				return nil, false, err
			}
			return clone(p), false, nil
		case p.State == StateRejected && now.Sub(p.Updated) < s.opts.RejectCooldown:
			// Recently declined; respect the human's decision for the cooldown.
			return clone(p), false, nil
		}
		// Terminal and past cooldown: fall through and revive as a fresh
		// pending proposal, keeping the same ID.
	}

	p := &Proposal{
		ID:       c.ID,
		Kind:     c.Kind,
		Severity: c.Severity,
		Prefix:   c.Prefix,
		TTL:      Duration(c.TTL),
		Reason:   c.Reason,
		Summary:  c.Summary,
		Evidence: c.Evidence,
		State:    StatePending,
		Created:  now,
		Updated:  now,
		LastSeen: now,
		Seen:     1,
	}
	s.byID[p.ID] = p

	// Autonomy: only if the operator opted this kind in. Even then the
	// never-block guard above has already run, and Apply re-checks it. The "*"
	// wildcard opts every kind in — the posture control uses it for the
	// aggressive level, where anything the analyzer flags gets applied.
	if s.opts.AutoApply[c.Kind] || s.opts.AutoApply["*"] {
		if err := s.applyLocked(p, "auto"); err != nil {
			// Keep the proposal as pending so a human can see and retry; do not
			// lose it just because auto-apply failed.
			p.Note = "auto-apply failed: " + err.Error()
			p.Updated = now
		}
	}

	if err := s.save(); err != nil {
		return nil, false, err
	}
	return clone(p), true, nil
}

// Approve applies a pending proposal. Approval and application are one step:
// there is no value in an approved-but-not-enforced limbo for an action this
// small.
func (s *Store) Approve(id, by string) (*Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	if p.State != StatePending {
		return nil, ErrWrongState
	}
	if err := s.applyLocked(p, by); err != nil {
		return nil, err
	}
	if err := s.save(); err != nil {
		return nil, err
	}
	return clone(p), nil
}

// Reject declines a pending proposal, recording who and why.
func (s *Store) Reject(id, by, note string) (*Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	if p.State != StatePending {
		return nil, ErrWrongState
	}
	p.State = StateRejected
	p.DecidedBy = by
	p.Note = note
	p.Updated = s.now()
	if err := s.save(); err != nil {
		return nil, err
	}
	return clone(p), nil
}

// Rollback reverses an applied proposal, removing the block from the filter.
func (s *Store) Rollback(id, by string) (*Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	if p.State != StateApplied {
		return nil, ErrWrongState
	}
	if s.opts.Enforcer == nil {
		return nil, ErrNoEnforcer
	}
	if err := s.opts.Enforcer.Unblock(p.Prefix); err != nil {
		return nil, fmt.Errorf("proposals: rollback: %w", err)
	}
	p.State = StateRolledBack
	p.DecidedBy = by
	p.Updated = s.now()
	if err := s.save(); err != nil {
		return nil, err
	}
	return clone(p), nil
}

// applyLocked pushes the block into the filter and marks the proposal applied.
// Caller holds mu. The never-block guard runs here again, defensively, so no
// path — auto-apply, approve, a future caller — can enforce an exempt prefix.
func (s *Store) applyLocked(p *Proposal, by string) error {
	if s.exempt(p.Prefix) {
		return ErrExempt
	}
	if s.opts.Enforcer == nil {
		return ErrNoEnforcer
	}
	if err := s.opts.Enforcer.Block(p.Prefix, time.Duration(p.TTL), blockReason); err != nil {
		return fmt.Errorf("proposals: apply: %w", err)
	}
	now := s.now()
	p.State = StateApplied
	p.DecidedBy = by
	p.AppliedAt = now
	p.Updated = now
	return nil
}

// List returns proposals, newest first, after lazily expiring any applied blocks
// whose TTL has passed and pruning terminal proposals past retention.
func (s *Store) List() []Proposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconcileLocked()

	out := make([]Proposal, 0, len(s.byID))
	for _, p := range s.byID {
		out = append(out, *clone(p))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Updated.Equal(out[j].Updated) {
			return out[i].Updated.After(out[j].Updated)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns one proposal by ID.
func (s *Store) Get(id string) (*Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(p), nil
}

// reconcileLocked expires applied blocks whose TTL has lapsed and prunes old
// terminal proposals. Caller holds mu.
func (s *Store) reconcileLocked() {
	now := s.now()
	changed := false
	for id, p := range s.byID {
		if p.State == StateApplied && p.TTL > 0 && now.After(p.AppliedAt.Add(time.Duration(p.TTL))) {
			p.State = StateExpired
			p.Updated = now
			changed = true
		}
		if p.terminal() && now.Sub(p.Updated) > s.opts.Retention {
			delete(s.byID, id)
			changed = true
		}
	}
	if changed {
		_ = s.save() // best-effort; a failed prune is not worth failing a List
	}
}

// save writes all proposals atomically (temp then rename). Caller holds mu.
func (s *Store) save() error {
	list := make([]*Proposal, 0, len(s.byID))
	for _, p := range s.byID {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })

	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.opts.Path), 0o700); err != nil {
		return err
	}
	tmp := s.opts.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.opts.Path)
}

// clone returns a copy so callers can never mutate stored state through a
// returned pointer. The evidence map is shared read-only; it is never mutated
// after creation.
func clone(p *Proposal) *Proposal {
	c := *p
	return &c
}
