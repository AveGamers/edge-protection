package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"

	"github.com/AveGamers/edge-protection/internal/analysis"
	"github.com/AveGamers/edge-protection/internal/posture"
	"github.com/AveGamers/edge-protection/internal/proposals"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

// preset is one posture level's concrete fan-out across the three layers: the
// XDP volumetric filter, the sentry L7 rate budgets, and the proposal autonomy.
type preset struct {
	xdp       xdp.Config
	tuning    posture.Tuning  // rates only; the level is stamped in on write
	autoApply map[string]bool // proposal kinds applied without a human
}

// presets maps each level to its settings. These numbers are the starting
// point for calibration against real load — the ordering (softer → harder) is
// the contract, the exact thresholds are meant to be tuned.
//
// ponytail: hand-tuned defaults, not measured. Task #7 (Grenzwerte kalibrieren)
// replaces them once the dry-run counters have run against real traffic.
// UDP limits are per source and must carry one active player even at the
// strictest level: a Bedrock client sends tens of packets per second, Simple
// Voice Chat about 50 while speaking.
var presets = map[posture.Level]preset{
	posture.DryRun: {
		xdp:       xdp.Config{Enforce: false},
		tuning:    posture.Tuning{StatusRate: 30, StatusBurst: 60, LoginRate: 8, LoginBurst: 16},
		autoApply: nil,
	},
	posture.Engaged: {
		xdp:       xdp.Config{Enforce: true, SynRate: 60, SynBurst: 120, UDPRate: 600, UDPBurst: 1800},
		tuning:    posture.Tuning{StatusRate: 20, StatusBurst: 40, LoginRate: 5, LoginBurst: 10},
		autoApply: nil,
	},
	posture.Enforced: {
		xdp:    xdp.Config{Enforce: true, SynRate: 30, SynBurst: 60, UDPRate: 300, UDPBurst: 900},
		tuning: posture.Tuning{StatusRate: 10, StatusBurst: 20, LoginRate: 3, LoginBurst: 6},
		// Per-source block proposals apply on their own; broader actions still
		// wait for a human.
		autoApply: map[string]bool{
			analysis.KindHighDrop: true, analysis.KindSynFlood: true,
			analysis.KindUDPFlood: true, analysis.KindPortScan: true,
		},
	},
	posture.Aggressive: {
		// DropUnlisted stays off: it drops every port missing from the XDP map,
		// and a hand-run service missing from the registry would vanish (an
		// operator lockout has happened). Aggressive is tight limits
		// plus full autonomy, not "close every other port".
		xdp:       xdp.Config{Enforce: true, SynRate: 10, SynBurst: 20, UDPRate: 150, UDPBurst: 450},
		tuning:    posture.Tuning{StatusRate: 5, StatusBurst: 10, LoginRate: 2, LoginBurst: 4},
		autoApply: map[string]bool{"*": true}, // everything the analyzer flags
	},
}

// postureController owns the current protection level: it persists the choice,
// and applies a level's preset across XDP (via the loader), the proposal store,
// and the sentry tuning file. It implements api.PostureService.
type postureController struct {
	loader     *xdp.Loader // nil when XDP failed to load — posture still applies elsewhere
	store      *proposals.Store
	tuningPath string
	statePath  string
	log        *slog.Logger

	mu      sync.Mutex
	current posture.Level
}

type postureState struct {
	Level posture.Level `json:"level"`
}

// newPostureController restores the persisted level (default dry-run, the safe
// stance) but does not apply it yet — the caller does that once via ApplyCurrent
// after the subsystems are wired.
func newPostureController(loader *xdp.Loader, store *proposals.Store, tuningPath, statePath string, log *slog.Logger) *postureController {
	c := &postureController{
		loader: loader, store: store,
		tuningPath: tuningPath, statePath: statePath,
		log: log, current: posture.DryRun,
	}
	if data, err := os.ReadFile(statePath); err == nil {
		var s postureState
		if json.Unmarshal(data, &s) == nil && s.Level.Valid() {
			c.current = s.Level
		}
	}
	return c
}

// apply enforces l everywhere. Caller holds the lock (or is the constructor's
// single-threaded startup path).
func (c *postureController) apply(l posture.Level) error {
	p, ok := presets[l]
	if !ok {
		return fmt.Errorf("unknown posture level %q", l)
	}
	if c.loader != nil {
		// Posture owns enforcement and the volumetric limits; the adaptive
		// sampler owns SampleEvery/SamplePasses. Read-modify-write so a level
		// change never clobbers the sampler's fields.
		err := c.loader.UpdateConfig(func(cur *xdp.Config) {
			cur.Enforce = p.xdp.Enforce
			cur.DropUnlisted = p.xdp.DropUnlisted
			cur.SynRate, cur.SynBurst = p.xdp.SynRate, p.xdp.SynBurst
			cur.UDPRate, cur.UDPBurst = p.xdp.UDPRate, p.xdp.UDPBurst
		})
		if err != nil {
			return fmt.Errorf("xdp: %w", err)
		}
	}
	if c.store != nil {
		c.store.SetAutoApply(p.autoApply)
	}
	t := p.tuning
	t.Level = l
	if err := posture.WriteTuning(c.tuningPath, t); err != nil {
		return fmt.Errorf("tuning: %w", err)
	}
	return nil
}

// ApplyCurrent enforces the restored level at startup, so a node comes back up
// in the posture it was left in.
func (c *postureController) ApplyCurrent() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apply(c.current)
}

// Current reports the active level. Implements api.PostureService.
func (c *postureController) Current() posture.Level {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

// Set applies a new level and persists it. Implements api.PostureService.
func (c *postureController) Set(l posture.Level, by string) error {
	if !l.Valid() {
		return fmt.Errorf("invalid posture level %q", l)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.apply(l); err != nil {
		return err
	}
	c.current = l
	c.persist()
	c.log.Info("posture set", "level", l, "by", by)
	return nil
}

// persist writes the level atomically. Best effort: a lost write only means a
// restart falls back to the previous level, which is applied fresh anyway.
func (c *postureController) persist() {
	data, err := json.Marshal(postureState{Level: c.current})
	if err != nil {
		return
	}
	tmp := c.statePath + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, c.statePath)
	}
}
