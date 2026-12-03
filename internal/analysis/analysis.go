// Package analysis turns the filter's raw flow samples into a picture of who is
// sending what, and flags the sources that behave like an attack.
//
// It sits deliberately off the data path. The XDP filter and edge-sentry make
// the fast, cheap decisions inline; this package watches the samples they emit
// and reasons about patterns over time — a job that can be slow, allocate, and
// occasionally be wrong without ever slowing a packet down. Its output is
// evidence and suggestions, never an enforced action: turning a finding into a
// block is the proposals package's job, behind an approval step.
//
// The model is a tumbling window. Samples accumulate into the current window;
// once the window's duration elapses the window is "rolled" — findings and
// top-talkers are computed from what it holds, a baseline is updated, and a
// fresh window begins. This keeps memory bounded, makes every number refer to a
// definite span of time, and makes the whole thing deterministic to test.
package analysis

import (
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// Config tunes the analyzer. The zero value is not useful; use DefaultConfig and
// adjust. Thresholds are per window, so they scale with Window.
type Config struct {
	// Window is the length of one tumbling window.
	Window time.Duration
	// BaselineAlpha is the EWMA weight for the newest window when updating the
	// packets-per-second baseline. Higher reacts faster, lower is steadier.
	BaselineAlpha float64

	// MinPackets is the floor below which a source is never flagged, however bad
	// its ratios look — a handful of packets is noise, not an attack.
	MinPackets uint64
	// DropRateBlock is the fraction of a source's packets the filter had to
	// drop before the source is considered hostile enough to propose a block.
	DropRateBlock float64
	// SynPerWindow and UDPPerWindow are the per-window counts above which a
	// single source looks like a SYN or UDP flood.
	SynPerWindow uint64
	UDPPerWindow uint64
	// SpikeFactor multiplies the baseline: a window whose total rate exceeds
	// baseline*SpikeFactor is reported as a volumetric spike.
	SpikeFactor float64

	// BlockTTL is how long a proposed block should last once applied.
	BlockTTL time.Duration

	// MaxTalkers caps how many top-talkers a snapshot returns.
	MaxTalkers int
	// MaxTracked caps how many distinct sources one window tracks in detail.
	// Beyond it, packets still count toward totals but no new per-source row is
	// created — a flood from millions of spoofed addresses must not exhaust
	// memory here.
	MaxTracked int
}

// DefaultConfig is a sane starting point for a Minecraft edge. The thresholds
// are intentionally conservative: this node is in production, and a false block
// is worse than a missed one because a human still approves every action.
func DefaultConfig() Config {
	return Config{
		Window:        30 * time.Second,
		BaselineAlpha: 0.3,
		MinPackets:    400,
		DropRateBlock: 0.85,
		SynPerWindow:  1500,
		UDPPerWindow:  4000,
		SpikeFactor:   4,
		BlockTTL:      6 * time.Hour,
		MaxTalkers:    50,
		MaxTracked:    50000,
	}
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.Window <= 0 {
		c.Window = d.Window
	}
	if c.BaselineAlpha <= 0 || c.BaselineAlpha > 1 {
		c.BaselineAlpha = d.BaselineAlpha
	}
	if c.MinPackets == 0 {
		c.MinPackets = d.MinPackets
	}
	if c.DropRateBlock <= 0 {
		c.DropRateBlock = d.DropRateBlock
	}
	if c.SynPerWindow == 0 {
		c.SynPerWindow = d.SynPerWindow
	}
	if c.UDPPerWindow == 0 {
		c.UDPPerWindow = d.UDPPerWindow
	}
	if c.SpikeFactor <= 0 {
		c.SpikeFactor = d.SpikeFactor
	}
	if c.BlockTTL <= 0 {
		c.BlockTTL = d.BlockTTL
	}
	if c.MaxTalkers <= 0 {
		c.MaxTalkers = d.MaxTalkers
	}
	if c.MaxTracked <= 0 {
		c.MaxTracked = d.MaxTracked
	}
	return c
}

// talker is the per-source aggregate within one window.
type talker struct {
	packets uint64
	dropped uint64
	bytes   uint64
	syns    uint64
	udp     uint64
	// reasons counts drops by their filter reason, so a finding can name why a
	// source was dropped rather than just that it was.
	reasons map[uint8]uint64
	dports  map[uint16]struct{}
}

// Talker is a top-talker row in a snapshot.
type Talker struct {
	Addr     netip.Addr `json:"addr"`
	Packets  uint64     `json:"packets"`
	Dropped  uint64     `json:"dropped"`
	Bytes    uint64     `json:"bytes"`
	Syns     uint64     `json:"syns"`
	DropRate float64    `json:"dropRate"`
}

// Snapshot is the analyzer's view of the most recently completed window. It is a
// value copy, safe to hand to the API without holding any lock.
type Snapshot struct {
	Time         time.Time     `json:"time"`
	Window       time.Duration `json:"window"`
	WindowPPS    float64       `json:"windowPps"`
	BaselinePPS  float64       `json:"baselinePps"`
	TotalPackets uint64        `json:"totalPackets"`
	TotalDropped uint64        `json:"totalDropped"`
	Tracked      int           `json:"tracked"`
	TopTalkers   []Talker      `json:"topTalkers"`
	Findings     []Finding     `json:"findings"`
}

// Analyzer consumes flow samples and maintains the current and last-completed
// windows. It is safe for concurrent use: Observe is called from the event
// reader, Snapshot from API handlers.
type Analyzer struct {
	cfg Config

	mu       sync.Mutex
	curStart time.Time
	cur      map[netip.Addr]*talker
	// current-window running totals, kept separately so packets past MaxTracked
	// still count toward the rate even when no per-source row exists.
	curPackets uint64
	curDropped uint64
	overflow   bool

	baseline float64
	haveBase bool
	last     Snapshot
}

// New builds an Analyzer. now seeds the first window's start; pass time.Now in
// production and a fixed time in tests.
func New(cfg Config, now time.Time) *Analyzer {
	return &Analyzer{
		cfg:      cfg.withDefaults(),
		curStart: now,
		cur:      make(map[netip.Addr]*talker),
	}
}

// Observe folds one flow sample into the current window, rolling first if the
// window has elapsed.
// Observe folds one sampled flow into the current window. weight is how many
// real packets the sample stands for: 1 for a drop (the filter samples every
// drop) and the pass-sampling rate for a pass (passes are subsampled 1-in-N).
// Weighting here is what keeps every count and rate in real-traffic units even
// as the sampling rate changes between baseline and deep — without it a mode
// switch alone would look like a 10× traffic spike, and no threshold could be
// calibrated.
func (a *Analyzer) Observe(e xdp.Event, weight uint64) {
	if weight == 0 {
		weight = 1
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maybeRoll(e.Time)

	src := e.Source.Unmap()
	a.curPackets += weight
	if e.Dropped {
		a.curDropped += weight
	}

	t := a.cur[src]
	if t == nil {
		if len(a.cur) >= a.cfg.MaxTracked {
			// Detailed tracking is full; the packet still counted in totals
			// above. Note the overflow so a snapshot can say the picture is
			// partial rather than silently under-report a flood.
			a.overflow = true
			return
		}
		t = &talker{reasons: make(map[uint8]uint64), dports: make(map[uint16]struct{})}
		a.cur[src] = t
	}

	t.packets += weight
	t.bytes += weight * uint64(e.Length)
	if e.Dropped {
		t.dropped += weight
		t.reasons[e.Reason] += weight
	}
	if e.Proto == 17 {
		t.udp += weight
	}
	if e.SYN() {
		t.syns += weight
	}
	if len(t.dports) < 64 { // bound the set; 64 distinct ports already says "scan"
		t.dports[e.DPort] = struct{}{}
	}
}

// Tick gives the analyzer a chance to roll the window when traffic has gone
// quiet — Observe alone would never roll an idle window. Call it periodically.
func (a *Analyzer) Tick(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maybeRoll(now)
}

// Snapshot returns the most recently completed window's picture.
func (a *Analyzer) Snapshot() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last
}

// maybeRoll closes and recomputes the window if its duration has elapsed. It may
// roll more than once when a long gap spans several windows, so a burst after
// silence is not attributed to the stale window it lands in. Caller holds mu.
func (a *Analyzer) maybeRoll(now time.Time) {
	for !now.Before(a.curStart.Add(a.cfg.Window)) {
		a.roll(a.curStart.Add(a.cfg.Window))
	}
}

// roll computes findings from the current window, updates the baseline, and
// starts an empty window at end. Caller holds mu.
func (a *Analyzer) roll(end time.Time) {
	secs := a.cfg.Window.Seconds()
	windowPPS := float64(a.curPackets) / secs

	snap := Snapshot{
		Time:         end,
		Window:       a.cfg.Window,
		WindowPPS:    windowPPS,
		TotalPackets: a.curPackets,
		TotalDropped: a.curDropped,
		Tracked:      len(a.cur),
	}
	snap.TopTalkers = a.topTalkers()
	snap.Findings = a.detect(end, windowPPS)

	// Update the baseline from this window before we discard it.
	if !a.haveBase {
		a.baseline = windowPPS
		a.haveBase = true
	} else {
		a.baseline = a.cfg.BaselineAlpha*windowPPS + (1-a.cfg.BaselineAlpha)*a.baseline
	}
	snap.BaselinePPS = a.baseline

	a.last = snap

	// Reset for the next window.
	a.cur = make(map[netip.Addr]*talker)
	a.curPackets, a.curDropped, a.overflow = 0, 0, false
	a.curStart = end
}

// topTalkers returns the busiest sources in the current window, most packets
// first. Caller holds mu.
func (a *Analyzer) topTalkers() []Talker {
	rows := make([]Talker, 0, len(a.cur))
	for addr, t := range a.cur {
		dr := 0.0
		if t.packets > 0 {
			dr = float64(t.dropped) / float64(t.packets)
		}
		rows = append(rows, Talker{
			Addr:     addr,
			Packets:  t.packets,
			Dropped:  t.dropped,
			Bytes:    t.bytes,
			Syns:     t.syns,
			DropRate: dr,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Packets != rows[j].Packets {
			return rows[i].Packets > rows[j].Packets
		}
		return rows[i].Addr.Less(rows[j].Addr)
	})
	if len(rows) > a.cfg.MaxTalkers {
		rows = rows[:a.cfg.MaxTalkers]
	}
	return rows
}

func fmtRate(v float64) string { return fmt.Sprintf("%.0f", v) }
