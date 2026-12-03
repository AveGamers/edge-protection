package api

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/AveGamers/edge-protection/internal/analysis"
)

type fakeAnalysis struct{ snap analysis.Snapshot }

func (f fakeAnalysis) Snapshot() analysis.Snapshot { return f.snap }

// TestAnalysisHidesBlockedTalkers verifies the analysis endpoint drops top-talkers
// that are already in the filter — they are handled, so they must not resurface.
func TestAnalysisHidesBlockedTalkers(t *testing.T) {
	fx := newFakeXDP()
	_ = fx.Block(netip.MustParsePrefix("1.2.3.4/32"), 0, 0)

	s := &Server{
		xdp: fx,
		analysis: fakeAnalysis{analysis.Snapshot{TopTalkers: []analysis.Talker{
			{Addr: netip.MustParseAddr("1.2.3.4")}, // already blocked → filtered out
			{Addr: netip.MustParseAddr("5.6.7.8")}, // not blocked → kept
		}}},
	}

	w := httptest.NewRecorder()
	s.handleAnalysis(w, httptest.NewRequest("GET", "/api/analysis", nil))

	var got analysis.Snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.TopTalkers) != 1 || got.TopTalkers[0].Addr.String() != "5.6.7.8" {
		t.Fatalf("expected only the unblocked talker 5.6.7.8, got %v", got.TopTalkers)
	}
}
