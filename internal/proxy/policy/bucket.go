// Package policy decides which connections the edge admits.
//
// It sits above the XDP filter, which has already discarded known-bad sources
// and volumetric floods. What arrives here is traffic that looks legitimate at
// L3/L4 — so the judgements are about behaviour over time, not about single
// packets.
//
// The central distinction is between status pings and login attempts. A ping
// is anonymous, cheap and floodable; a login is expensive and attributable.
// Giving them one shared budget means a ping flood starves real players, which
// is precisely the attack. They get separate budgets.
package policy

import (
	"sync"
	"time"
)

// Bucket is a token bucket.
//
// Not safe for concurrent use on its own; Limiter provides the locking. Kept
// separate so the refill arithmetic can be tested without concurrency in the
// way.
type Bucket struct {
	tokens float64
	last   time.Time
}

// take removes one token if the budget allows, refilling first.
func (b *Bucket) take(rate float64, burst float64, now time.Time) bool {
	if b.last.IsZero() {
		// First sight of this source. Start full: a legitimate client must
		// never be penalised for being new.
		b.tokens = burst
		b.last = now
	}

	elapsed := now.Sub(b.last)
	if elapsed > 0 {
		b.tokens += elapsed.Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Limiter enforces a per-key rate with a bounded amount of memory.
//
// Bounded is the important word. The key is a client address, and under a
// spoofed-source or botnet flood the key space is effectively unlimited. A map
// that only grows is a memory exhaustion bug waiting to be triggered — so
// entries are evicted once the map exceeds maxKeys, oldest first.
type Limiter struct {
	rate    float64
	burst   float64
	maxKeys int
	ttl     time.Duration

	mu      sync.Mutex
	buckets map[string]*Bucket
}

// NewLimiter returns a limiter allowing rate events per second per key, with
// burst headroom.
//
// maxKeys bounds memory; when exceeded, entries idle for longer than ttl are
// dropped first, and if that is not enough, arbitrary entries follow. Evicting
// a bucket is safe: the key simply starts fresh, which is at worst momentarily
// permissive and never wrongly restrictive.
func NewLimiter(rate, burst float64, maxKeys int, ttl time.Duration) *Limiter {
	if maxKeys <= 0 {
		maxKeys = 100_000
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &Limiter{
		rate:    rate,
		burst:   burst,
		maxKeys: maxKeys,
		ttl:     ttl,
		buckets: make(map[string]*Bucket),
	}
}

// Allow reports whether an event from key fits within the budget.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.rate <= 0 {
		return true // limiter disabled
	}

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.evictLocked(now)
		}
		b = &Bucket{}
		l.buckets[key] = b
	}
	return b.take(l.rate, l.burst, now)
}

// SetRate retunes the limiter in place. Used by the posture control to tighten
// or loosen the L7 budgets without restarting sentry (which would drop every
// live player). rate <= 0 disables the limiter. Existing buckets keep their
// current fill; the new rate governs refill from now on.
func (l *Limiter) SetRate(rate, burst float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rate, l.burst = rate, burst
}

// Rate returns the current per-key rate, for status reporting.
func (l *Limiter) Rate() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rate
}

// evictLocked frees space. Caller holds the lock.
func (l *Limiter) evictLocked(now time.Time) {
	// First pass: anything idle longer than the TTL. Its bucket has long
	// since refilled to full, so the entry carries no information.
	cutoff := now.Add(-l.ttl)
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < l.maxKeys {
		return
	}

	// Second pass: still full, so drop an arbitrary tenth. Go's map iteration
	// order is randomised, which makes this a fair-enough sample without the
	// cost of sorting under a flood — exactly when this path is hit.
	target := len(l.buckets) / 10
	if target < 1 {
		target = 1
	}
	for k := range l.buckets {
		delete(l.buckets, k)
		target--
		if target <= 0 {
			return
		}
	}
}

// Len reports the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Reap drops entries idle for longer than the TTL, returning how many went.
// Intended for a periodic sweep so memory is reclaimed without waiting for
// pressure.
func (l *Limiter) Reap(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.ttl)
	n := 0
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
			n++
		}
	}
	return n
}
