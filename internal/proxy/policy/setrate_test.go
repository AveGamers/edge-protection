package policy_test

import (
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/proxy/policy"
)

// TestLimiterSetRate covers the live retune the posture control relies on: a
// limiter can go from disabled to enforcing and back without being recreated.
func TestLimiterSetRate(t *testing.T) {
	now := time.Now()
	l := policy.NewLimiter(0, 0, 100, time.Minute) // disabled

	if !l.Allow("k", now) {
		t.Fatal("a disabled limiter must allow everything")
	}

	l.SetRate(1, 1) // 1/s, burst 1 → one event per instant
	if !l.Allow("k", now) {
		t.Fatal("first event is within the burst")
	}
	if l.Allow("k", now) {
		t.Fatal("second event at the same instant must be denied after retune")
	}
	if l.Rate() != 1 {
		t.Fatalf("Rate() = %v, want 1", l.Rate())
	}

	l.SetRate(0, 0) // back to disabled
	if !l.Allow("k", now) {
		t.Fatal("re-disabling must allow again")
	}
}
