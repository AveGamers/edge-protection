package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// TestXDPConfigJSONKeys locks the wire names of the filter config. The dashboard
// reads lower-cased keys; if xdp.Config loses its json tags Go marshals
// "Enforce" and the SPA reads undefined, showing the filter as "Dry-Run"
// regardless of its real mode — while Prometheus (reading the map) shows
// enforce. That split was a real bug; this keeps it fixed.
func TestXDPConfigJSONKeys(t *testing.T) {
	b, err := json.Marshal(xdp.Config{Enforce: true, SynRate: 30})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"enforce":true`, `"dropUnlisted":`, `"synRate":30`, `"sampleEvery":`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, `"Enforce"`) {
		t.Errorf("capitalised key leaked (json tags lost): %s", s)
	}
}
