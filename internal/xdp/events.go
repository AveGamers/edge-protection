package xdp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/AveGamers/edge-protection/bpf"
)

// Event is one sampled flow, as seen by the filter.
//
// This is the raw input to traffic analysis. It is deliberately thin: what the
// filter saw and what it decided, nothing interpreted. Enrichment (GeoIP, ASN,
// reputation) happens further up, where it can be changed without touching the
// data path.
type Event struct {
	// Time is wall-clock, converted from the kernel's monotonic timestamp so
	// events can be correlated with logs from everything else.
	Time time.Time `json:"time"`

	Source   netip.Addr `json:"source"`
	SPort    uint16     `json:"sport"`
	DPort    uint16     `json:"dport"`
	Proto    uint8      `json:"proto"`
	Length   uint32     `json:"length"`
	TCPFlags uint8      `json:"tcpFlags"`

	// Dropped reports the verdict. In dry-run mode this is still set for
	// packets that were nevertheless delivered — that is the point.
	Dropped bool   `json:"dropped"`
	Reason  uint8  `json:"reason"`
	Why     string `json:"why"`
}

// SYN reports whether this was a bare connection attempt.
func (e Event) SYN() bool { return e.TCPFlags&0x02 != 0 && e.TCPFlags&0x10 == 0 }

// Events streams flow samples until ctx is cancelled or the reader fails.
//
// The returned channel is closed when streaming ends. Errors are delivered on
// the error channel, which is buffered so a caller that stops reading cannot
// wedge the reader goroutine.
//
// Samples are best-effort by design: when the ring buffer is full the kernel
// discards rather than blocks, and the loss is counted in Stats.EventsLost.
// Under attack, dropping observability beats slowing the data path.
func (l *Loader) Events(ctx context.Context) (<-chan Event, <-chan error, error) {
	rd, err := ringbuf.NewReader(l.maps().Events)
	if err != nil {
		return nil, nil, fmt.Errorf("xdp: opening event ring buffer: %w", err)
	}

	// Establish the mapping between the kernel's monotonic clock and wall
	// time once. Doing it per event would be a syscall on the hot path, and
	// the drift over a reader's lifetime is irrelevant for flow analysis.
	mono, err := ktime()
	if err != nil {
		rd.Close()
		return nil, nil, err
	}
	epoch := time.Now().Add(-time.Duration(mono))

	events := make(chan Event, 1024)
	errs := make(chan error, 1)

	go func() {
		defer close(events)
		defer close(errs)
		defer rd.Close()

		// Unblock the blocking Read below when the caller gives up.
		go func() {
			<-ctx.Done()
			rd.Close()
		}()

		var raw bpf.EdgeFilterEdgeEvent
		for {
			rec, err := rd.Read()
			if err != nil {
				// A closed reader is the normal way this loop ends.
				if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
					return
				}
				select {
				case errs <- fmt.Errorf("xdp: reading events: %w", err):
				default:
				}
				return
			}

			if err := binary.Read(bytes.NewReader(rec.RawSample),
				binary.LittleEndian, &raw); err != nil {
				// A malformed record means our Go type and the C struct have
				// diverged. Report it rather than silently emitting nonsense.
				select {
				case errs <- fmt.Errorf("xdp: decoding event: %w", err):
				default:
				}
				continue
			}

			select {
			case events <- decodeEvent(raw, epoch):
			case <-ctx.Done():
				return
			default:
				// Consumer is behind. Dropping here is the same trade-off the
				// kernel makes: analysis must never throttle the data path.
			}
		}
	}()

	return events, errs, nil
}

func decodeEvent(raw bpf.EdgeFilterEdgeEvent, epoch time.Time) Event {
	var src netip.Addr
	if raw.Family == 4 {
		src = netip.AddrFrom4([4]byte(raw.Saddr[:4]))
	} else {
		src = netip.AddrFrom16(raw.Saddr)
	}

	return Event{
		Time:     epoch.Add(time.Duration(raw.TsNs)),
		Source:   src,
		SPort:    raw.Sport,
		DPort:    raw.Dport,
		Proto:    raw.Proto,
		Length:   raw.PktLen,
		TCPFlags: raw.TcpFlags,
		Dropped:  raw.Verdict == 1,
		Reason:   raw.Reason,
		Why:      ReasonName(raw.Reason),
	}
}
