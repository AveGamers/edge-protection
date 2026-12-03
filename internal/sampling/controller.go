// Package sampling adapts how much of the accepted traffic the XDP filter
// mirrors to the analyzer, so the analysis is detailed when someone is looking
// and cheap when no one is.
//
// The filter always mirrors drops; accepted packets it mirrors only when asked,
// and then only one slice in SampleEvery. Left at a coarse rate this is nearly
// free but shows little of normal traffic; turned fine it shows the real picture
// but costs ring-buffer and userspace work. Rather than pick one, this
// controller runs a coarse baseline continuously and switches to a fine
// "deep capture" while there is a reason to — an operator watching the analysis
// page, an agent querying over MCP, a manual request, or an attack in progress —
// then falls back automatically once the reason passes.
package sampling

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// Filter is the slice of the XDP loader this controller needs.
type Filter interface {
	UpdateConfig(func(*xdp.Config)) error
}

// Options tune the controller. Zero values fall back to sensible defaults.
type Options struct {
	// BaselineEvery is the coarse pass-sampling rate held when idle.
	BaselineEvery uint32
	// DeepEvery is the fine rate used during a deep capture. Lower is finer.
	DeepEvery uint32
	// ActiveWindow is how long after the last viewer touch the capture stays
	// deep — long enough that a page polling every 10s keeps it deep, short
	// enough that closing the page lets it fall back within a minute or so.
	ActiveWindow time.Duration
	// Interval is how often the controller reconsiders the mode.
	Interval time.Duration
}

func (o Options) withDefaults() Options {
	if o.BaselineEvery == 0 {
		o.BaselineEvery = 100
	}
	if o.DeepEvery == 0 {
		o.DeepEvery = 8
	}
	if o.ActiveWindow <= 0 {
		o.ActiveWindow = 90 * time.Second
	}
	if o.Interval <= 0 {
		o.Interval = 5 * time.Second
	}
	return o
}

// Status is the controller's current state, for the API and UI.
type Status struct {
	Mode         string    `json:"mode"` // "baseline" | "deep"
	Deep         bool      `json:"deep"`
	SampleEvery  uint32    `json:"sampleEvery"`
	ActiveViewer bool      `json:"activeViewer"`
	DeepUntil    time.Time `json:"deepUntil,omitempty"`
}

// Controller owns the filter's pass-sampling configuration.
type Controller struct {
	filter Filter
	opts   Options
	log    *slog.Logger
	now    func() time.Time

	mu         sync.Mutex
	lastTouch  time.Time
	forceUntil time.Time
	deep       bool
	started    bool
}

// New builds a controller. It does not touch the filter until Start.
func New(filter Filter, opts Options, log *slog.Logger) *Controller {
	if log == nil {
		log = slog.Default()
	}
	return &Controller{filter: filter, opts: opts.withDefaults(), log: log, now: time.Now}
}

// Start applies the baseline (turning on pass-sampling) and runs the control
// loop until ctx is cancelled.
func (c *Controller) Start(ctx context.Context) {
	c.apply(false) // baseline, pass-sampling on
	c.mu.Lock()
	c.started = true
	c.mu.Unlock()
	go c.loop(ctx)
}

func (c *Controller) loop(ctx context.Context) {
	t := time.NewTicker(c.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.reconcile()
		}
	}
}

// Touch records viewer activity — someone fetched the analysis. While touches
// keep coming, the capture stays deep.
func (c *Controller) Touch() {
	c.mu.Lock()
	c.lastTouch = c.now()
	c.mu.Unlock()
	c.reconcile()
}

// SampleEvery reports the pass-sampling rate currently in effect (baseline or
// deep). It is the weight a passed sample stands for: one sampled pass represents
// roughly this many real packets, which is what lets the analyzer turn sampled
// counts back into real-traffic estimates.
func (c *Controller) SampleEvery() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deep {
		return c.opts.DeepEvery
	}
	return c.opts.BaselineEvery
}

// ForceDeep keeps the capture deep for at least d, regardless of viewer
// activity — for a manual request or a detected attack.
func (c *Controller) ForceDeep(d time.Duration) {
	c.mu.Lock()
	until := c.now().Add(d)
	if until.After(c.forceUntil) {
		c.forceUntil = until
	}
	c.mu.Unlock()
	c.reconcile()
}

// Status reports the current mode.
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	st := Status{
		Deep:         c.deep,
		ActiveViewer: now.Sub(c.lastTouch) < c.opts.ActiveWindow,
	}
	st.Mode = "baseline"
	st.SampleEvery = c.opts.BaselineEvery
	if c.deep {
		st.Mode = "deep"
		st.SampleEvery = c.opts.DeepEvery
	}
	if c.forceUntil.After(now) {
		st.DeepUntil = c.forceUntil
	}
	return st
}

// desiredDeep decides the mode from the current reasons. Caller holds mu.
func (c *Controller) desiredDeepLocked(now time.Time) bool {
	if now.Sub(c.lastTouch) < c.opts.ActiveWindow {
		return true
	}
	if c.forceUntil.After(now) {
		return true
	}
	return false
}

// reconcile switches the filter to the mode the current reasons call for, but
// only when that differs from what is already applied — so a steady state does
// not rewrite the config every few seconds.
func (c *Controller) reconcile() {
	c.mu.Lock()
	if !c.started {
		c.mu.Unlock()
		return
	}
	want := c.desiredDeepLocked(c.now())
	if want == c.deep {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	c.apply(want)
}

// apply writes the sampling fields into the filter, preserving everything else
// (enforce, rate limits). It updates c.deep only on success.
func (c *Controller) apply(deep bool) {
	every := c.opts.BaselineEvery
	if deep {
		every = c.opts.DeepEvery
	}
	err := c.filter.UpdateConfig(func(cfg *xdp.Config) {
		cfg.SamplePasses = true
		cfg.SampleEvery = every
	})
	if err != nil {
		c.log.Warn("sampling: writing filter config", "err", err)
		return
	}
	c.mu.Lock()
	c.deep = deep
	c.mu.Unlock()
	mode := "baseline"
	if deep {
		mode = "deep"
	}
	c.log.Info("sampling mode changed", "mode", mode, "sampleEvery", every)
}
