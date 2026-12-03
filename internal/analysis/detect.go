package analysis

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// Severity ranks a finding. It drives ordering in the UI and, later, how eager
// the autonomy policy is to act.
type Severity string

const (
	SevInfo     Severity = "info"
	SevWarning  Severity = "warning"
	SevCritical Severity = "critical"
)

func (s Severity) rank() int {
	switch s {
	case SevCritical:
		return 3
	case SevWarning:
		return 2
	case SevInfo:
		return 1
	default:
		return 0
	}
}

// Kinds of finding. Kept as constants so the API, UI and proposal mapping all
// agree on the strings.
const (
	KindHighDrop = "high-drop-source"
	KindSynFlood = "syn-flood-source"
	KindUDPFlood = "udp-flood-source"
	KindPortScan = "port-scan-source"
	KindVolSpike = "volumetric-spike"
)

// SuggestedAction is the concrete change a finding argues for. A finding with a
// nil Action is informational — worth showing, not worth acting on.
type SuggestedAction struct {
	Type   string        `json:"type"` // currently only "block"
	Prefix netip.Prefix  `json:"prefix"`
	TTL    time.Duration `json:"ttl"`
	Reason string        `json:"reason"`
}

// Finding is one observation about the last window. ID is stable across windows
// for the same kind and subject, so the proposals layer can deduplicate a source
// that keeps reappearing instead of filing a new proposal every 30 seconds.
type Finding struct {
	ID       string           `json:"id"`
	Kind     string           `json:"kind"`
	Severity Severity         `json:"severity"`
	Subject  netip.Addr       `json:"subject,omitempty"`
	Summary  string           `json:"summary"`
	Evidence map[string]any   `json:"evidence"`
	Observed time.Time        `json:"observed"`
	Window   time.Duration    `json:"window"`
	Action   *SuggestedAction `json:"action,omitempty"`
}

// detect runs every detector over the current window and returns the findings,
// most severe first. Caller holds mu.
func (a *Analyzer) detect(end time.Time, windowPPS float64) []Finding {
	var out []Finding

	// Per-source detectors. A single source earns at most one block-bearing
	// finding — the most specific one — so we don't file three proposals for the
	// same address. Informational findings can still stack.
	for addr, t := range a.cur {
		if t.packets < a.cfg.MinPackets {
			continue
		}
		dropRate := float64(t.dropped) / float64(t.packets)
		prefix := netip.PrefixFrom(addr, addr.BitLen())

		switch {
		case t.syns >= a.cfg.SynPerWindow && dropRate >= 0.5:
			out = append(out, blockFinding(KindSynFlood, SevCritical, addr, prefix,
				fmt.Sprintf("%s: %d SYNs/window, %.0f%% dropped — looks like a SYN flood",
					addr, t.syns, dropRate*100),
				map[string]any{"syns": t.syns, "packets": t.packets, "dropRate": round(dropRate)},
				a.cfg, end, "syn-flood"))

		case t.udp >= a.cfg.UDPPerWindow && dropRate >= 0.5:
			out = append(out, blockFinding(KindUDPFlood, SevCritical, addr, prefix,
				fmt.Sprintf("%s: %d UDP packets/window, %.0f%% dropped — looks like a UDP flood",
					addr, t.udp, dropRate*100),
				map[string]any{"udp": t.udp, "packets": t.packets, "dropRate": round(dropRate)},
				a.cfg, end, "udp-flood"))

		case dropRate >= a.cfg.DropRateBlock:
			sev := SevWarning
			if t.packets >= a.cfg.MinPackets*10 {
				sev = SevCritical
			}
			out = append(out, blockFinding(KindHighDrop, sev, addr, prefix,
				fmt.Sprintf("%s: %d Pakete/Fenster, %.0f%% vom Filter verworfen (%s)",
					addr, t.packets, dropRate*100, dominantReason(t.reasons)),
				map[string]any{
					"packets": t.packets, "dropped": t.dropped,
					"dropRate": round(dropRate), "reason": dominantReason(t.reasons),
				},
				a.cfg, end, "high-drop"))
		}

		// Port scan is informational: many distinct destination ports from one
		// source. It does not on its own justify a block on a shared edge.
		if len(t.dports) >= 32 {
			out = append(out, Finding{
				ID:       "portscan:" + addr.String(),
				Kind:     KindPortScan,
				Severity: SevWarning,
				Subject:  addr,
				Summary:  fmt.Sprintf("%s: %d verschiedene Zielports angefasst — Portscan", addr, len(t.dports)),
				Evidence: map[string]any{"distinctPorts": len(t.dports), "packets": t.packets},
				Observed: end,
				Window:   a.cfg.Window,
			})
		}
	}

	// Volumetric spike is global, not per-source: total rate far above baseline.
	if a.haveBase && a.baseline > 100 && windowPPS > a.baseline*a.cfg.SpikeFactor {
		out = append(out, Finding{
			ID:       "spike",
			Kind:     KindVolSpike,
			Severity: SevWarning,
			Summary: fmt.Sprintf("Total rate %s pkt/s is %.1fx above the baseline (%s pkt/s)",
				fmtRate(windowPPS), windowPPS/a.baseline, fmtRate(a.baseline)),
			Evidence: map[string]any{
				"windowPps": round(windowPPS), "baselinePps": round(a.baseline),
				"factor": round(windowPPS / a.baseline),
			},
			Observed: end,
			Window:   a.cfg.Window,
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity.rank() != out[j].Severity.rank() {
			return out[i].Severity.rank() > out[j].Severity.rank()
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func blockFinding(kind string, sev Severity, addr netip.Addr, prefix netip.Prefix,
	summary string, ev map[string]any, cfg Config, end time.Time, reason string) Finding {
	return Finding{
		ID:       kind + ":" + addr.String(),
		Kind:     kind,
		Severity: sev,
		Subject:  addr,
		Summary:  summary,
		Evidence: ev,
		Observed: end,
		Window:   cfg.Window,
		Action: &SuggestedAction{
			Type:   "block",
			Prefix: prefix,
			TTL:    cfg.BlockTTL,
			Reason: reason,
		},
	}
}

// dominantReason names the most common drop reason among a source's drops.
func dominantReason(reasons map[uint8]uint64) string {
	var best uint8
	var bestN uint64
	for r, n := range reasons {
		if n > bestN {
			best, bestN = r, n
		}
	}
	if bestN == 0 {
		return "unbekannt"
	}
	return xdp.ReasonName(best)
}

func round(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
