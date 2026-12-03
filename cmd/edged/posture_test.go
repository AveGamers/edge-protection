package main

import (
	"testing"

	"github.com/AveGamers/edge-protection/internal/analysis"
	"github.com/AveGamers/edge-protection/internal/posture"
)

// allKinds is every finding the analyzer can raise — the universe a preset's
// autonomy is measured against.
var allKinds = []string{
	analysis.KindHighDrop, analysis.KindSynFlood, analysis.KindUDPFlood,
	analysis.KindPortScan, analysis.KindVolSpike,
}

// autoApplies reports whether a preset would auto-apply a given finding kind,
// honouring the "*" wildcard — the same rule the store uses.
func autoApplies(p preset, kind string) bool {
	return p.autoApply[kind] || p.autoApply["*"]
}

// TestPresetsHonourTheOrdering guards the contract the whole feature rests on:
// every level has a preset, only dry-run leaves XDP observing, and each step up
// is at least as strict as the one below (rate limits never loosen, autonomy
// never shrinks). A miswired preset that silently loosened protection on a
// "higher" level would be the worst kind of bug here.
func TestPresetsHonourTheOrdering(t *testing.T) {
	for _, l := range posture.Ordered {
		if _, ok := presets[l]; !ok {
			t.Fatalf("no preset for level %s", l)
		}
	}
	if presets[posture.DryRun].xdp.Enforce {
		t.Error("dry-run must not enforce")
	}
	for _, l := range posture.Ordered[1:] {
		if !presets[l].xdp.Enforce {
			t.Errorf("%s must enforce", l)
		}
	}

	// SYN/UDP budgets must not loosen as the level rises (0 = unset at dry-run
	// is skipped: a disabled limiter is looser by design and only dry-run has it).
	for i := 2; i < len(posture.Ordered); i++ {
		lo, hi := presets[posture.Ordered[i-1]].xdp, presets[posture.Ordered[i]].xdp
		if hi.SynRate > lo.SynRate || hi.UDPRate > lo.UDPRate {
			t.Errorf("%s loosens rate limits vs %s", posture.Ordered[i], posture.Ordered[i-1])
		}
		lt, ht := presets[posture.Ordered[i-1]].tuning, presets[posture.Ordered[i]].tuning
		if ht.LoginRate > lt.LoginRate || ht.StatusRate > lt.StatusRate {
			t.Errorf("%s loosens L7 budgets vs %s", posture.Ordered[i], posture.Ordered[i-1])
		}
		// Autonomy must never shrink: anything the lower level auto-applies, the
		// higher one must too (measured by real coverage, honouring "*").
		lp, hp := presets[posture.Ordered[i-1]], presets[posture.Ordered[i]]
		for _, kind := range allKinds {
			if autoApplies(lp, kind) && !autoApplies(hp, kind) {
				t.Errorf("%s drops autonomy for %s that %s had", posture.Ordered[i], kind, posture.Ordered[i-1])
			}
		}
	}

	// No preset may enable DropUnlisted: the XDP port allowlist never contains
	// SSH or the dashboard, so dropping unlisted ports locks the operator out of
	// a live node. It stays an expert-only granular toggle, never a one-click
	// posture. (Regression guard for a real operator lockout.)
	for _, l := range posture.Ordered {
		if presets[l].xdp.DropUnlisted {
			t.Errorf("%s enables DropUnlisted — that locks out SSH/dashboard", l)
		}
	}

	// Aggressive is the only level with the "*" autonomy wildcard.
	if !presets[posture.Aggressive].autoApply["*"] {
		t.Error("aggressive must auto-apply everything")
	}
}
