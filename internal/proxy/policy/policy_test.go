package policy

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)

// ---------------------------------------------------------------------------
// Limiter
// ---------------------------------------------------------------------------

func TestNewSourceStartsWithFullBurst(t *testing.T) {
	// A legitimate player must never be penalised for being seen for the
	// first time — that would break every new connection under load.
	l := NewLimiter(1, 5, 0, 0)
	for i := 0; i < 5; i++ {
		if !l.Allow("1.2.3.4", t0) {
			t.Fatalf("event %d of the initial burst was rejected", i+1)
		}
	}
	if l.Allow("1.2.3.4", t0) {
		t.Error("burst should be exhausted after 5 events")
	}
}

func TestRefillFollowsElapsedTime(t *testing.T) {
	l := NewLimiter(10, 10, 0, 0) // 10/s
	for i := 0; i < 10; i++ {
		l.Allow("k", t0)
	}
	if l.Allow("k", t0) {
		t.Fatal("bucket should be empty")
	}

	// Half a second at 10/s is five tokens.
	half := t0.Add(500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if !l.Allow("k", half) {
			t.Fatalf("refilled token %d was rejected", i+1)
		}
	}
	if l.Allow("k", half) {
		t.Error("only five tokens should have refilled")
	}
}

func TestRefillIsCappedAtBurst(t *testing.T) {
	// An idle source must not accumulate an unbounded credit it can spend in
	// one go — that would let a patient attacker bypass the limit entirely.
	l := NewLimiter(100, 10, 0, 0)
	l.Allow("k", t0)

	late := t0.Add(time.Hour)
	n := 0
	for l.Allow("k", late) {
		n++
		if n > 100 {
			t.Fatal("bucket refilled past its burst")
		}
	}
	if n != 10 {
		t.Errorf("burst after an hour idle = %d, want 10", n)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l := NewLimiter(1, 2, 0, 0)
	for i := 0; i < 2; i++ {
		l.Allow("a", t0)
	}
	if l.Allow("a", t0) {
		t.Fatal("a should be exhausted")
	}
	if !l.Allow("b", t0) {
		t.Error("b must have its own budget")
	}
}

func TestZeroRateDisablesLimiter(t *testing.T) {
	l := NewLimiter(0, 0, 0, 0)
	for i := 0; i < 1000; i++ {
		if !l.Allow("k", t0) {
			t.Fatal("a disabled limiter must allow everything")
		}
	}
	if l.Len() != 0 {
		t.Error("a disabled limiter should not allocate state")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	// This is the property that matters under attack: the key space is the
	// set of source addresses, which an attacker controls. Unbounded growth
	// here is a memory exhaustion bug they can trigger at will.
	const maxKeys = 1000
	l := NewLimiter(10, 10, maxKeys, time.Minute)

	for i := 0; i < maxKeys*20; i++ {
		l.Allow(fmt.Sprintf("10.0.%d.%d", i/256%256, i%256), t0)
		if got := l.Len(); got > maxKeys {
			t.Fatalf("after %d distinct keys the limiter holds %d, cap is %d", i+1, got, maxKeys)
		}
	}
	if l.Len() == 0 {
		t.Error("eviction removed everything")
	}
}

func TestReapDropsIdleKeys(t *testing.T) {
	l := NewLimiter(10, 10, 0, time.Minute)
	l.Allow("old", t0)
	l.Allow("fresh", t0.Add(90*time.Second))

	if n := l.Reap(t0.Add(2 * time.Minute)); n != 1 {
		t.Errorf("reaped %d, want 1", n)
	}
	if l.Len() != 1 {
		t.Errorf("%d keys left, want 1", l.Len())
	}
}

func TestLimiterIsConcurrencySafe(t *testing.T) {
	l := NewLimiter(1000, 1000, 500, time.Minute)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				l.Allow(fmt.Sprintf("key-%d", (g*500+i)%800), t0)
			}
		}(g)
	}
	wg.Wait()
	if l.Len() > 500 {
		t.Errorf("cap exceeded under concurrency: %d", l.Len())
	}
}

// ---------------------------------------------------------------------------
// StatusCache
// ---------------------------------------------------------------------------

func TestCacheMissAsksForRefreshExactlyOnce(t *testing.T) {
	// The thundering herd is the whole point: when an entry expires under a
	// ping flood, hundreds of requests miss simultaneously. If each is told
	// to refresh, the flood reaches the backend anyway.
	c := NewStatusCache(10*time.Second, 0)

	_, fresh, refresh := c.Lookup("mc.example.com", t0)
	if fresh || !refresh {
		t.Fatalf("first lookup: fresh=%v refresh=%v, want false/true", fresh, refresh)
	}
	for i := 0; i < 100; i++ {
		_, _, refresh := c.Lookup("mc.example.com", t0)
		if refresh {
			t.Fatalf("lookup %d was also told to refresh", i+2)
		}
	}
}

func TestCacheServesFreshWithoutRefresh(t *testing.T) {
	c := NewStatusCache(10*time.Second, 0)
	c.Lookup("h", t0)
	c.Store("h", []byte("motd"), t0)

	payload, fresh, refresh := c.Lookup("h", t0.Add(5*time.Second))
	if !fresh || refresh {
		t.Errorf("fresh=%v refresh=%v, want true/false", fresh, refresh)
	}
	if string(payload) != "motd" {
		t.Errorf("payload = %q", payload)
	}
}

func TestStaleIsServedWhileRefreshing(t *testing.T) {
	// Showing players an offline server during a backend hiccup is worse than
	// a slightly old MOTD — and serving stale removes the incentive to hammer
	// the backend exactly when it is already struggling.
	c := NewStatusCache(10*time.Second, time.Minute)
	c.Lookup("h", t0)
	c.Store("h", []byte("motd"), t0)

	at := t0.Add(30 * time.Second) // past TTL, inside the stale window
	payload, fresh, refresh := c.Lookup("h", at)
	if fresh {
		t.Error("entry should not be reported fresh")
	}
	if !refresh {
		t.Error("caller should have been told to refresh")
	}
	if string(payload) != "motd" {
		t.Errorf("stale payload should still be served, got %q", payload)
	}

	// A second caller gets the stale payload but no refresh instruction.
	_, _, refresh2 := c.Lookup("h", at)
	if refresh2 {
		t.Error("only one caller should refresh at a time")
	}
}

func TestPayloadDroppedPastStaleWindow(t *testing.T) {
	c := NewStatusCache(10*time.Second, 10*time.Second)
	c.Lookup("h", t0)
	c.Store("h", []byte("motd"), t0)

	payload, fresh, refresh := c.Lookup("h", t0.Add(time.Minute))
	if fresh || payload != nil {
		t.Error("an entry past the stale window must not be served")
	}
	if !refresh {
		t.Error("caller should refresh")
	}
}

func TestFailReleasesTheRefreshSlot(t *testing.T) {
	// Without this, one failed fetch leaves the entry marked in-flight
	// forever and nothing ever retries — the cache silently goes cold.
	c := NewStatusCache(10*time.Second, time.Minute)
	c.Lookup("h", t0)
	c.Store("h", []byte("motd"), t0)

	at := t0.Add(30 * time.Second)
	c.Lookup("h", at) // takes the refresh slot
	c.Fail("h")

	_, _, refresh := c.Lookup("h", at)
	if !refresh {
		t.Fatal("after Fail, the next caller must be allowed to retry")
	}

	// The stale payload must have survived the failure.
	payload, _, _ := c.Lookup("h", at)
	if string(payload) != "motd" {
		t.Errorf("Fail must not discard the payload, got %q", payload)
	}
}

func TestInvalidateForcesRefetch(t *testing.T) {
	c := NewStatusCache(time.Minute, 0)
	c.Lookup("h", t0)
	c.Store("h", []byte("motd"), t0)
	c.Invalidate("h")

	_, fresh, refresh := c.Lookup("h", t0)
	if fresh || !refresh {
		t.Error("after Invalidate the next lookup must refetch")
	}
}

func TestReapLeavesInFlightEntriesAlone(t *testing.T) {
	c := NewStatusCache(time.Second, 0)
	c.Lookup("fetching", t0) // marked in-flight, never stored
	c.Lookup("done", t0)
	c.Store("done", []byte("x"), t0)

	c.Reap(t0.Add(time.Hour))

	// The in-flight entry must survive: reaping it would let a second
	// refresh start while the first is still running.
	if _, _, refresh := c.Lookup("fetching", t0.Add(time.Hour)); refresh {
		t.Error("an in-flight entry was reaped, allowing a duplicate fetch")
	}
}

func TestCacheIsConcurrencySafe(t *testing.T) {
	c := NewStatusCache(50*time.Millisecond, 50*time.Millisecond)
	var wg sync.WaitGroup
	var refreshes int64
	var mu sync.Mutex

	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _, refresh := c.Lookup("h", time.Now())
				if refresh {
					mu.Lock()
					refreshes++
					mu.Unlock()
					c.Store("h", []byte("motd"), time.Now())
				}
			}
		}()
	}
	wg.Wait()

	// 6400 lookups. Without herd suppression this would be in the thousands.
	if refreshes > 200 {
		t.Errorf("%d refreshes from 6400 lookups — herd suppression is not working", refreshes)
	}
	if refreshes == 0 {
		t.Error("no refresh happened at all")
	}
}
