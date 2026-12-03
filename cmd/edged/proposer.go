package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/AveGamers/edge-protection/internal/analysis"
	"github.com/AveGamers/edge-protection/internal/proposals"
	"github.com/AveGamers/edge-protection/internal/sampling"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

// attackDeepCapture is how long a critical finding holds the fine capture, so an
// attack is recorded in detail even if no one is watching the page.
const attackDeepCapture = 10 * time.Minute

// startProposer wires the filter's flow samples into the analyzer and turns the
// analyzer's findings into proposals. It runs two goroutines that stop when ctx
// is cancelled: a reader that folds every sample into the analyzer, and a
// harvester that rolls the analysis window on a timer and files any block-worthy
// findings as proposals.
//
// Nothing here enforces anything. Filing a proposal is where the pipeline stops
// unless a human (or, if explicitly enabled, autonomy) approves it. That
// separation is deliberate: this node is in production, and analysis running
// wrong must never be able to drop real players on its own.
func startProposer(ctx context.Context, l *xdp.Loader, a *analysis.Analyzer, store *proposals.Store, sampler *sampling.Controller, window time.Duration, log *slog.Logger) {
	events, errs, err := l.Events(ctx)
	if err != nil {
		log.Warn("traffic analysis: cannot open event stream; analyzer disabled", "err", err)
		return
	}

	// Reader: every sample folds into the analyzer. Best-effort by design —
	// under load the kernel drops samples before this ever slows the data path.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case e, ok := <-events:
				if !ok {
					return
				}
				// A dropped flow is sampled 1:1; a passed flow is subsampled at
				// the current rate, so it stands for that many real packets.
				// Weighting here keeps the analysis in real-traffic units across
				// baseline/deep switches.
				weight := uint64(1)
				if !e.Dropped && sampler != nil {
					if n := sampler.SampleEvery(); n > 1 {
						weight = uint64(n)
					}
				}
				a.Observe(e, weight)
			case err, ok := <-errs:
				if ok && err != nil {
					log.Warn("traffic analysis: event stream error", "err", err)
				}
			}
		}
	}()

	// Harvester: on each window boundary, roll the analyzer (so an idle window
	// still closes) and file findings as proposals.
	go func() {
		t := time.NewTicker(window)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				a.Tick(now)
				harvest(a, store, sampler, l, log)
			}
		}
	}()

	log.Info("traffic analysis running", "window", window)
}

// harvest maps the current findings to proposal candidates. Deduplication,
// cooldown after rejection and the never-block guard all live in the store, so
// this can file every window without creating noise.
func harvest(a *analysis.Analyzer, store *proposals.Store, sampler *sampling.Controller, l *xdp.Loader, log *slog.Logger) {
	for _, f := range a.Snapshot().Findings {
		// A critical finding means an attack is in progress — capture it in
		// detail for a while even if no operator is on the page.
		if f.Severity == analysis.SevCritical && sampler != nil {
			sampler.ForceDeep(attackDeepCapture)
		}
		if f.Action == nil || f.Action.Type != "block" {
			continue // informational finding; nothing to propose
		}
		// Don't propose blocking something the filter already blocks — a feed or
		// an earlier decision may already cover it. Proposing it again is noise,
		// and approving it would be a no-op.
		if l != nil {
			if blocked, err := l.Contains(f.Action.Prefix.Addr()); err == nil && blocked {
				continue
			}
		}
		_, created, err := store.Upsert(proposals.Candidate{
			ID:       f.ID,
			Kind:     f.Kind,
			Severity: string(f.Severity),
			Prefix:   f.Action.Prefix,
			TTL:      f.Action.TTL,
			Reason:   f.Action.Reason,
			Summary:  f.Summary,
			Evidence: f.Evidence,
		})
		switch {
		case errors.Is(err, proposals.ErrExempt):
			// Target is protected; the analyzer flagged an address we will never
			// block. Silently skip — this is the guard working, not an error.
		case err != nil:
			log.Warn("could not file proposal", "id", f.ID, "err", err)
		case created:
			log.Info("filed block proposal", "id", f.ID, "prefix", f.Action.Prefix, "kind", f.Kind, "severity", f.Severity)
		}
	}
}
