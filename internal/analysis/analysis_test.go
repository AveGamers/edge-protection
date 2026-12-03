package analysis

import (
	"net/netip"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func ev(src string, dropped bool, reason uint8, at time.Time) xdp.Event {
	return xdp.Event{
		Time:    at,
		Source:  netip.MustParseAddr(src),
		DPort:   25565,
		Proto:   6,
		Length:  60,
		Dropped: dropped,
		Reason:  reason,
	}
}

// feed sends n identical events, all inside the first window, each standing for
// one real packet (weight 1) — the raw-count basis the threshold tests rely on.
func feed(a *Analyzer, e xdp.Event, n int) {
	for i := 0; i < n; i++ {
		a.Observe(e, 1)
	}
}

// TestWeightingYieldsRealTrafficUnits checks that a passed sample weighted by
// the sampling rate reconstructs real counts, so a source that mostly passes is
// not mistaken for one that mostly drops. This is the property that makes the
// drop-rate threshold mean the same thing at any sampling rate.
func TestWeightingYieldsRealTrafficUnits(t *testing.T) {
	a := New(DefaultConfig(), t0)
	addr := netip.MustParseAddr("203.0.113.9")
	pass := xdp.Event{Time: t0.Add(time.Second), Source: addr, Proto: 6, Length: 100, Dropped: false}
	drop := xdp.Event{Time: t0.Add(time.Second), Source: addr, Proto: 6, Length: 100, Dropped: true, Reason: 1}

	// 10 passed samples at 1-in-100 → 1000 real passes; 50 dropped samples at
	// 1:1 → 50 real drops. Real drop rate ≈ 50/1050 ≈ 4.8%.
	for i := 0; i < 10; i++ {
		a.Observe(pass, 100)
	}
	for i := 0; i < 50; i++ {
		a.Observe(drop, 1)
	}
	a.Tick(t0.Add(DefaultConfig().Window + time.Second))
	snap := a.Snapshot()

	if snap.TotalPackets != 1050 {
		t.Errorf("total packets = %d, want 1050 (weighted)", snap.TotalPackets)
	}
	if len(snap.TopTalkers) != 1 {
		t.Fatalf("expected 1 talker, got %d", len(snap.TopTalkers))
	}
	dr := snap.TopTalkers[0].DropRate
	if dr < 0.045 || dr > 0.052 {
		t.Errorf("drop rate = %.4f, want ~0.048 (real), not the ~0.83 an unweighted count would give", dr)
	}
}

func findBySubject(s Snapshot, kind, addr string) *Finding {
	for i := range s.Findings {
		f := &s.Findings[i]
		if f.Kind == kind && f.Subject.String() == addr {
			return f
		}
	}
	return nil
}

func TestHighDropSourceProducesBlockProposal(t *testing.T) {
	cfg := DefaultConfig()
	a := New(cfg, t0)

	// 1000 packets from one source, 95% dropped as blocklist hits.
	feed(a, ev("203.0.113.7", true, xdp.ReasonBlocklist, t0.Add(time.Second)), 950)
	feed(a, ev("203.0.113.7", false, 0, t0.Add(time.Second)), 50)
	// A legit source well under MinPackets must never be flagged.
	feed(a, ev("198.51.100.9", false, 0, t0.Add(time.Second)), 30)

	// Roll the window.
	a.Tick(t0.Add(cfg.Window + time.Second))
	snap := a.Snapshot()

	f := findBySubject(snap, KindHighDrop, "203.0.113.7")
	if f == nil {
		t.Fatalf("expected a high-drop finding for 203.0.113.7, got %+v", snap.Findings)
	}
	if f.Action == nil || f.Action.Type != "block" {
		t.Fatalf("high-drop finding must suggest a block, got %+v", f.Action)
	}
	if f.Action.Prefix.Addr().String() != "203.0.113.7" {
		t.Fatalf("block prefix should target the source, got %s", f.Action.Prefix)
	}
	if findBySubject(snap, KindHighDrop, "198.51.100.9") != nil {
		t.Fatal("a low-volume legit source must not be flagged")
	}
}

func TestSynFloodClassified(t *testing.T) {
	cfg := DefaultConfig()
	a := New(cfg, t0)

	syn := ev("203.0.113.50", true, xdp.ReasonSynRate, t0.Add(time.Second))
	syn.TCPFlags = 0x02 // SYN
	feed(a, syn, int(cfg.SynPerWindow)+100)

	a.Tick(t0.Add(cfg.Window + time.Second))
	snap := a.Snapshot()

	if findBySubject(snap, KindSynFlood, "203.0.113.50") == nil {
		t.Fatalf("expected a syn-flood finding, got %+v", snap.Findings)
	}
}

func TestQuietTrafficNoFindings(t *testing.T) {
	a := New(DefaultConfig(), t0)
	feed(a, ev("198.51.100.1", false, 0, t0.Add(time.Second)), 100)
	a.Tick(t0.Add(DefaultConfig().Window + time.Second))
	if got := len(a.Snapshot().Findings); got != 0 {
		t.Fatalf("clean traffic should produce no findings, got %d", got)
	}
}

func TestMaxTrackedBounded(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxTracked = 10
	a := New(cfg, t0)
	// 100 distinct sources, one packet each — only 10 get detailed rows, but
	// every packet still counts toward the total.
	for i := 0; i < 100; i++ {
		addr := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
		a.Observe(xdp.Event{Time: t0.Add(time.Second), Source: addr, Proto: 6, Length: 60}, 1)
	}
	a.Tick(t0.Add(cfg.Window + time.Second))
	snap := a.Snapshot()
	if snap.Tracked > 10 {
		t.Fatalf("tracked sources must be capped at 10, got %d", snap.Tracked)
	}
	if snap.TotalPackets != 100 {
		t.Fatalf("all 100 packets must count toward the total, got %d", snap.TotalPackets)
	}
}
