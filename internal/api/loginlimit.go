package api

import (
	"sync"
	"time"
)

// loginLimiter throttles login attempts per key (client address, or account
// for second-factor changes) with a fixed window. A success clears the count,
// so only consecutive failures accumulate.
type loginLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]*loginEntry
	now     func() time.Time
}

type loginEntry struct {
	attempts int
	start    time.Time
}

// maxTrackedClients bounds memory when an attacker rotates source addresses.
const maxTrackedClients = 10000

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, entries: make(map[string]*loginEntry), now: time.Now}
}

// Reserve counts an attempt for the client before any work is done and
// reports whether it may proceed. Counting up front means a parallel burst
// cannot slip past the limit before its first failure is recorded.
func (l *loginLimiter) Reserve(client string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[client]
	if !ok || now.Sub(e.start) >= l.window {
		if !ok && len(l.entries) >= maxTrackedClients {
			l.pruneLocked(now)
		}
		l.entries[client] = &loginEntry{attempts: 1, start: now}
		return true
	}
	if e.attempts >= l.max {
		return false
	}
	e.attempts++
	return true
}

// Allowed reports whether the key is under its limit, without counting.
func (l *loginLimiter) Allowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	return !ok || l.now().Sub(e.start) >= l.window || e.attempts < l.max
}

// Fail counts a failed attempt for the key.
func (l *loginLimiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[key]
	if !ok || now.Sub(e.start) >= l.window {
		if !ok && len(l.entries) >= maxTrackedClients {
			l.pruneLocked(now)
		}
		l.entries[key] = &loginEntry{attempts: 1, start: now}
		return
	}
	e.attempts++
}

// Success clears the key's attempt count.
func (l *loginLimiter) Success(client string) {
	l.mu.Lock()
	delete(l.entries, client)
	l.mu.Unlock()
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.start) >= l.window {
			delete(l.entries, k)
		}
	}
	// Still full: every entry is live. Dropping one at random is preferable to
	// unbounded growth; the evicted client simply gets a fresh window.
	for k := range l.entries {
		if len(l.entries) < maxTrackedClients {
			break
		}
		delete(l.entries, k)
	}
}
