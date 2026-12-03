package policy

import (
	"sync"
	"time"
)

// StatusCache holds server list ping responses so the edge can answer them
// itself.
//
// This is the single highest-value filter for a Minecraft edge. A status ping
// is anonymous, requires no authentication, and a client may send one whenever
// it likes — which makes it the cheapest possible way to generate load. Served
// from here, a ping flood costs a map lookup and a write, and the backend
// never learns it happened.
//
// The cache is keyed by hostname, because that is what the client routes on
// and what determines which backend would have answered.
type StatusCache struct {
	ttl time.Duration

	// staleFor is how long an expired entry may still be served when the
	// backend is unreachable. Answering with a slightly old MOTD beats
	// showing players an offline server during a backend hiccup — and it
	// removes the incentive to hammer the backend precisely when it is
	// already struggling.
	staleFor time.Duration

	mu      sync.RWMutex
	entries map[string]*statusEntry
}

type statusEntry struct {
	payload   []byte
	fetchedAt time.Time

	// inFlight guards against a thundering herd: when an entry expires under
	// load, hundreds of pings would otherwise all miss and all hit the
	// backend at once.
	inFlight bool
}

// NewStatusCache returns a cache holding responses for ttl, and serving stale
// answers for up to staleFor beyond that when a refresh fails.
func NewStatusCache(ttl, staleFor time.Duration) *StatusCache {
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	if staleFor < 0 {
		staleFor = 0
	}
	return &StatusCache{
		ttl:      ttl,
		staleFor: staleFor,
		entries:  make(map[string]*statusEntry),
	}
}

// Lookup returns a cached response for host.
//
// fresh reports whether the entry is within its TTL. A stale entry is still
// returned when it is inside the stale window, so the caller can serve it
// while a refresh happens — or instead of one, if the backend is down.
//
// refresh reports whether the caller should fetch a new response. Only one
// caller is told to refresh at a time, so an expiry under load does not turn
// into a stampede against the backend.
func (c *StatusCache) Lookup(host string, now time.Time) (payload []byte, fresh, refresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[host]
	if !ok {
		// Nothing cached. Mark in-flight immediately so concurrent pings for
		// the same host do not all go to the backend.
		c.entries[host] = &statusEntry{inFlight: true}
		return nil, false, true
	}

	age := now.Sub(e.fetchedAt)
	switch {
	case e.payload != nil && age < c.ttl:
		return e.payload, true, false

	case e.payload != nil && age < c.ttl+c.staleFor:
		// Usable but old. Exactly one caller gets told to refresh.
		if !e.inFlight {
			e.inFlight = true
			return e.payload, false, true
		}
		return e.payload, false, false

	default:
		// Too old to serve, or never populated.
		if !e.inFlight {
			e.inFlight = true
			return nil, false, true
		}
		return nil, false, false
	}
}

// Store records a response and clears the in-flight marker.
func (c *StatusCache) Store(host string, payload []byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[host]
	if !ok {
		e = &statusEntry{}
		c.entries[host] = e
	}
	e.payload = payload
	e.fetchedAt = now
	e.inFlight = false
}

// Fail clears the in-flight marker after a failed refresh, leaving any
// existing payload in place so it can continue to be served stale.
//
// Without this, one failed fetch would leave the entry marked in-flight
// forever and no caller would ever try again.
func (c *StatusCache) Fail(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if e, ok := c.entries[host]; ok {
		e.inFlight = false
	}
}

// Invalidate drops a host's entry, forcing the next ping to refetch.
func (c *StatusCache) Invalidate(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, host)
}

// Len reports the number of cached hosts.
func (c *StatusCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Reap removes entries past their usable lifetime.
//
// The key space is bounded by the configured hostnames, so this is
// housekeeping rather than a defence — but an edge that answers wildcard
// routes can accumulate entries for hostnames nobody uses any more.
func (c *StatusCache) Reap(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	limit := c.ttl + c.staleFor
	n := 0
	for host, e := range c.entries {
		if e.inFlight {
			continue // someone is fetching; leave it alone
		}
		if now.Sub(e.fetchedAt) > limit {
			delete(c.entries, host)
			n++
		}
	}
	return n
}
