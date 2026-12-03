package auth

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one audited action.
//
// The audit log answers "who changed what, and when" after the fact — the
// question that matters most during an incident and the one a sellable product
// is expected to be able to answer. Every mutating API call and every login
// produces one.
type Event struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Action  string    `json:"action"`
	Outcome string    `json:"outcome"` // ok | failed | denied
	Detail  string    `json:"detail,omitempty"`

	// Target names what was acted on: a service name, a blocked prefix, a peer.
	Target string `json:"target,omitempty"`

	// From is the client address the action came from.
	From string `json:"from,omitempty"`
}

// AuditLog appends events to a JSON-lines file and keeps a recent ring in
// memory for the UI.
//
// JSON lines (one object per line, append-only) because it survives a crash
// mid-write — a truncated last line loses one event, not the whole log — and it
// is trivially greppable and shippable to Loki without a parser.
type AuditLog struct {
	mu   sync.Mutex
	f    *os.File
	ring []Event
	max  int
}

// OpenAuditLog opens or creates the audit log at path, keeping the last
// ringSize events in memory for quick display.
func OpenAuditLog(path string, ringSize int) (*AuditLog, error) {
	if ringSize <= 0 {
		ringSize = 500
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	ring := loadTail(path, ringSize)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &AuditLog{f: f, max: ringSize, ring: ring}, nil
}

// loadTail reads the last n events, so the dashboard still shows what happened
// before a restart (an update restarts edged). Unreadable lines are skipped.
func loadTail(path string, n int) []Event {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var ring []Event
	rd := bufio.NewReader(f)
	for {
		line, err := rd.ReadBytes('\n')
		var e Event
		if len(line) > 0 && json.Unmarshal(line, &e) == nil {
			ring = append(ring, e)
			if len(ring) > n {
				ring = ring[1:]
			}
		}
		if err != nil {
			return ring
		}
	}
}

// clip bounds an audit field.
func clip(s string) string {
	const maxField = 1024
	if len(s) > maxField {
		return s[:maxField] + "…"
	}
	return s
}

// Record appends an event. It never returns an error to the caller: a failure
// to write the audit log must not block or fail the action being audited —
// that would let a full disk become a denial of service on the whole control
// plane. A write failure is dropped after being surfaced through the file's
// own errors elsewhere.
func (l *AuditLog) Record(e Event) {
	if l == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	// Request input can reach these fields; bound them so one event stays one readable line.
	e.Detail, e.Target = clip(e.Detail), clip(e.Target)
	data, err := json.Marshal(e)
	if err != nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.f != nil {
		_, _ = l.f.Write(append(data, '\n'))
	}

	l.ring = append(l.ring, e)
	if len(l.ring) > l.max {
		// Drop the oldest. Copying keeps the backing array from growing
		// without bound over a long-running process.
		l.ring = append([]Event(nil), l.ring[len(l.ring)-l.max:]...)
	}
}

// Recent returns up to n of the most recent events, newest first.
func (l *AuditLog) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]Event, n)
	for i := 0; i < n; i++ {
		out[i] = l.ring[len(l.ring)-1-i]
	}
	return out
}

// Close flushes and closes the underlying file.
func (l *AuditLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
