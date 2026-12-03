// Package proposals is the approval gate between traffic analysis and the
// kernel. The analyzer says "this source looks like an attack"; nothing it says
// touches the filter until a proposal derived from it is approved and applied —
// by a human in the UI, an agent over MCP, or, only where an operator has
// explicitly opted in, the autonomy policy.
//
// Every proposal is a small, reversible action (today: block one prefix for a
// TTL) with the evidence that argued for it attached, and a state machine that
// records who decided what and when. Applying calls the Enforcer; rolling back
// calls it again in reverse. The store is a plain JSON file so the whole history
// is auditable and survives a restart.
package proposals

import (
	"fmt"
	"net/netip"
	"time"
)

// State is where a proposal sits in its lifecycle.
type State string

const (
	// StatePending awaits a decision.
	StatePending State = "pending"
	// StateApplied means the action is live in the filter.
	StateApplied State = "applied"
	// StateRejected means a decider declined it; it will not act.
	StateRejected State = "rejected"
	// StateRolledBack means an applied action was reversed.
	StateRolledBack State = "rolled_back"
	// StateExpired means an applied block's TTL has passed; the kernel has
	// already forgotten it, so there is nothing to roll back.
	StateExpired State = "expired"
)

// blockReason mirrors REASON_BLOCKLIST in bpf/edge_filter.h. Kept local so this
// package does not depend on the xdp package.
const blockReason uint8 = 1

// Enforcer is the filter as this package needs it: put a prefix in the
// blocklist, take it out. *xdp.Loader satisfies this.
type Enforcer interface {
	Block(prefix netip.Prefix, ttl time.Duration, reason uint8) error
	Unblock(prefix netip.Prefix) error
}

// Candidate is a proposal-to-be, produced from an analysis finding. The caller
// (edged) maps findings to candidates so this package need not import analysis.
type Candidate struct {
	// ID is stable for the same source and kind, so re-observing an attacker
	// refreshes one proposal instead of filing a new one each window.
	ID       string
	Kind     string
	Severity string
	Prefix   netip.Prefix
	TTL      time.Duration
	Reason   string
	Summary  string
	Evidence map[string]any
}

// Proposal is a candidate plus its lifecycle. It is what the API serves.
type Proposal struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Severity string         `json:"severity"`
	Prefix   netip.Prefix   `json:"prefix"`
	TTL      Duration       `json:"ttl"`
	Reason   string         `json:"reason"`
	Summary  string         `json:"summary"`
	Evidence map[string]any `json:"evidence"`

	State     State     `json:"state"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
	LastSeen  time.Time `json:"lastSeen"`
	Seen      int       `json:"seen"`
	DecidedBy string    `json:"decidedBy,omitempty"`
	Note      string    `json:"note,omitempty"`
	AppliedAt time.Time `json:"appliedAt,omitempty"`
}

// Duration is a time.Duration that marshals to a human string ("6h0m0s") rather
// than a nanosecond integer, so the stored file and API are readable.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Duration(d).String() + `"`), nil
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	if len(b) >= 2 && b[0] == '"' {
		v, err := time.ParseDuration(string(b[1 : len(b)-1]))
		if err != nil {
			return err
		}
		*d = Duration(v)
		return nil
	}
	// Tolerate a bare nanosecond integer for forward/backward compatibility.
	var n int64
	if _, err := fmt.Sscan(string(b), &n); err != nil {
		return err
	}
	*d = Duration(n)
	return nil
}

// open reports whether a proposal is still in play (not yet decided or currently
// enforced), which is what dedup and auto-apply care about.
func (p *Proposal) open() bool {
	return p.State == StatePending || p.State == StateApplied
}

// terminal reports whether a proposal has reached a final state and could be
// pruned once old enough.
func (p *Proposal) terminal() bool {
	return p.State == StateRejected || p.State == StateRolledBack || p.State == StateExpired
}
