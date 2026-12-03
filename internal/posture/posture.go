// Package posture models the global protection level — the single control that
// moves the whole edge from observing to dropping. One named level fans out to
// three layers at once: the XDP volumetric filter (enforce + rate limits), the
// edge-sentry L7 budgets (login/status rate limits), and the proposal autonomy
// (which analyzer findings get applied without a human).
//
// This package is deliberately a leaf: it holds the level names, the tuning
// values sentry consumes, and the file that carries them between processes. The
// preset table that maps a level to concrete XDP/proposal settings lives in
// edged, which owns those subsystems — keeping this package free of the xdp
// dependency so edge-sentry can import it without pulling the kernel loader in.
package posture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Level is the protection posture, from observe-only to under-attack.
type Level string

const (
	// DryRun counts what enforcing would drop but drops nothing — the safe
	// starting point for a new node or after a config change.
	DryRun Level = "dry-run"
	// Engaged enforces, but only egregious floods die; the L7 budgets stay
	// generous so legitimate players are never caught.
	Engaged Level = "engaged"
	// Enforced is the standard posture: normal rate limits, and per-source
	// block proposals apply on their own.
	Enforced Level = "enforced"
	// Aggressive is for a sustained attack: tight limits, unlisted ports
	// dropped, every analyzer finding auto-applied. May catch some legit.
	Aggressive Level = "aggressive"
)

// Ordered lists the levels from softest to hardest — the order the UI slider
// and any "raise/lower" logic use.
var Ordered = []Level{DryRun, Engaged, Enforced, Aggressive}

// Info describes a level for the dashboard: a label, a one-line explanation,
// and a tone hint (ok/info/warn/bad) for the colour.
type Info struct {
	Level       Level  `json:"level"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Tone        string `json:"tone"`
}

// Catalog is the ordered level metadata shown in the dashboard.
var Catalog = []Info{
	{DryRun, "Dry-Run", "Counts only, drops nothing. Safe for observing.", "info"},
	{Engaged, "Engaged", "Enforces, but loosely — only gross floods are dropped.", "ok"},
	{Enforced, "Enforced", "Standard protection: normal limits, block proposals automatic.", "warn"},
	{Aggressive, "Aggressive", "Tight limits, everything automatic. For sustained attacks.", "bad"},
}

// Valid reports whether l is a known level.
func (l Level) Valid() bool {
	for _, k := range Ordered {
		if l == k {
			return true
		}
	}
	return false
}

// Rank is the position from softest (0) to hardest, or -1 if unknown. Used to
// decide whether a change is a raise (needs a confirmation) or a lower.
func (l Level) Rank() int {
	for i, k := range Ordered {
		if l == k {
			return i
		}
	}
	return -1
}

// Tuning is the L7 slice of a posture: the per-source rate budgets edge-sentry
// enforces. edged writes it; edge-sentry watches the file and retunes its
// limiters in place. A zero rate disables that limiter.
type Tuning struct {
	Level       Level   `json:"level"`
	StatusRate  float64 `json:"statusRate"`
	StatusBurst float64 `json:"statusBurst"`
	LoginRate   float64 `json:"loginRate"`
	LoginBurst  float64 `json:"loginBurst"`
}

// WriteTuning persists t to path atomically (write-temp-then-rename), so a
// watcher never reads a half-written file.
func WriteTuning(path string, t Tuning) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

// ReadTuning loads the tuning file. A missing file is not an error: the caller
// keeps its current (config-file) budgets until edged writes one.
func ReadTuning(path string) (Tuning, bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Tuning{}, false, nil
	}
	if err != nil {
		return Tuning{}, false, err
	}
	var t Tuning
	if err := json.Unmarshal(data, &t); err != nil {
		return Tuning{}, false, fmt.Errorf("posture: parsing tuning %s: %w", path, err)
	}
	return t, true, nil
}
