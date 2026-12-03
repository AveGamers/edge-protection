package sampling

import (
	"sync"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// fakeFilter records the config it is given and preserves unrelated fields.
type fakeFilter struct {
	mu  sync.Mutex
	cfg xdp.Config
}

func (f *fakeFilter) UpdateConfig(change func(*xdp.Config)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.cfg)
	return nil
}
func (f *fakeFilter) get() xdp.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg
}

func newController(f *fakeFilter, now *time.Time) *Controller {
	c := New(f, Options{BaselineEvery: 100, DeepEvery: 8, ActiveWindow: 90 * time.Second}, nil)
	c.now = func() time.Time { return *now }
	return c
}

func TestBaselineTurnsOnPassSampling(t *testing.T) {
	f := &fakeFilter{cfg: xdp.Config{Enforce: true, SynRate: 20}}
	now := time.Now()
	c := newController(f, &now)
	c.apply(false) // baseline (what Start does first)

	got := f.get()
	if !got.SamplePasses {
		t.Fatal("baseline must enable pass-sampling so the analyzer sees traffic")
	}
	if got.SampleEvery != 100 {
		t.Fatalf("baseline SampleEvery = %d, want 100", got.SampleEvery)
	}
	// Unrelated config must be preserved.
	if !got.Enforce || got.SynRate != 20 {
		t.Fatalf("unrelated config was clobbered: %+v", got)
	}
}

func TestTouchGoesDeepThenFallsBack(t *testing.T) {
	f := &fakeFilter{}
	now := time.Now()
	c := newController(f, &now)
	c.Start(discardCtx())

	c.Touch()
	if !c.Status().Deep || f.get().SampleEvery != 8 {
		t.Fatalf("a viewer touch should switch to deep, got %+v", c.Status())
	}

	// Within the active window it stays deep.
	now = now.Add(60 * time.Second)
	c.reconcile()
	if !c.Status().Deep {
		t.Fatal("should stay deep within the active window")
	}

	// Past the active window it falls back to baseline.
	now = now.Add(60 * time.Second)
	c.reconcile()
	if c.Status().Deep || f.get().SampleEvery != 100 {
		t.Fatalf("should fall back to baseline after the window, got %+v", c.Status())
	}
}

func TestForceDeepHoldsRegardlessOfViewers(t *testing.T) {
	f := &fakeFilter{}
	now := time.Now()
	c := newController(f, &now)
	c.Start(discardCtx())

	c.ForceDeep(5 * time.Minute)
	if !c.Status().Deep {
		t.Fatal("ForceDeep should switch to deep immediately")
	}
	// No viewer activity, but the force keeps it deep for its duration.
	now = now.Add(3 * time.Minute)
	c.reconcile()
	if !c.Status().Deep {
		t.Fatal("force should hold deep for its full duration")
	}
	// After it expires, back to baseline.
	now = now.Add(3 * time.Minute)
	c.reconcile()
	if c.Status().Deep {
		t.Fatal("should fall back after the force expires")
	}
}

func discardCtx() (ctx contextDone) { return contextDone{} }

// contextDone is a context that is never cancelled, used so Start's loop
// goroutine simply lives for the test; we drive reconcile() manually.
type contextDone struct{}

func (contextDone) Deadline() (time.Time, bool) { return time.Time{}, false }
func (contextDone) Done() <-chan struct{}       { return nil }
func (contextDone) Err() error                  { return nil }
func (contextDone) Value(any) any               { return nil }
