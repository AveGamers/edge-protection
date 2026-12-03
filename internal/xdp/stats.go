package xdp

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Statistics slots, mirroring enum edge_stat in bpf/edge_filter.h. The order
// is load-bearing: these are array indices, not names.
const (
	StatPktsTotal = iota
	StatPktsPassed
	StatPktsDropped
	StatWouldDrop
	StatBlocklistHit
	StatMalformed
	StatPortClosed
	StatSynRate
	StatUDPRate
	StatRakNetInvalid
	StatRakNetValidated
	StatIPv4
	StatIPv6
	StatNonIP
	StatEventsLost
	statMax
)

// Stats is a snapshot of the filter's counters.
type Stats struct {
	PktsTotal   uint64 `json:"pktsTotal"`
	PktsPassed  uint64 `json:"pktsPassed"`
	PktsDropped uint64 `json:"pktsDropped"`

	// WouldDrop counts packets judged drop-worthy regardless of mode. In
	// dry-run this is the number that matters: it is what enforcing would
	// have cost, measured against real traffic.
	WouldDrop uint64 `json:"wouldDrop"`

	BlocklistHit    uint64 `json:"blocklistHit"`
	Malformed       uint64 `json:"malformed"`
	PortClosed      uint64 `json:"portClosed"`
	SynRate         uint64 `json:"synRate"`
	UDPRate         uint64 `json:"udpRate"`
	RakNetInvalid   uint64 `json:"raknetInvalid"`
	RakNetValidated uint64 `json:"raknetValidated"`
	IPv4            uint64 `json:"ipv4"`
	IPv6            uint64 `json:"ipv6"`
	NonIP           uint64 `json:"nonIP"`
	EventsLost      uint64 `json:"eventsLost"`
}

// Stats reads and sums the per-CPU counters.
func (l *Loader) Stats() (Stats, error) {
	raw := make([]uint64, statMax)

	for slot := range raw {
		// The map is per-CPU, so a lookup yields one value per possible CPU.
		// Summing is correct here: these are monotonic counters, and which
		// CPU handled a packet is not information anybody needs.
		var perCPU []uint64
		if err := l.maps().Stats.Lookup(uint32(slot), &perCPU); err != nil {
			return Stats{}, fmt.Errorf("xdp: reading stat %d: %w", slot, err)
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		raw[slot] = sum
	}

	return Stats{
		PktsTotal:       raw[StatPktsTotal],
		PktsPassed:      raw[StatPktsPassed],
		PktsDropped:     raw[StatPktsDropped],
		WouldDrop:       raw[StatWouldDrop],
		BlocklistHit:    raw[StatBlocklistHit],
		Malformed:       raw[StatMalformed],
		PortClosed:      raw[StatPortClosed],
		SynRate:         raw[StatSynRate],
		UDPRate:         raw[StatUDPRate],
		RakNetInvalid:   raw[StatRakNetInvalid],
		RakNetValidated: raw[StatRakNetValidated],
		IPv4:            raw[StatIPv4],
		IPv6:            raw[StatIPv6],
		NonIP:           raw[StatNonIP],
		EventsLost:      raw[StatEventsLost],
	}, nil
}

// DropRate returns the share of packets that were, or would have been,
// dropped. Useful as the single number to watch during a dry-run: a rule that
// suddenly wants to drop a large fraction of traffic is a rule to look at
// before enforcing it.
func (s Stats) DropRate() float64 {
	if s.PktsTotal == 0 {
		return 0
	}
	return float64(s.WouldDrop) / float64(s.PktsTotal)
}

// ktime reads the clock bpf_ktime_get_ns is based on, so that expiry
// timestamps computed in userspace mean the same thing in the data path.
func ktime() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("xdp: reading monotonic clock: %w", err)
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec), nil
}

// netInterface resolves an interface name to its index.
func netInterface(name string) (int, error) {
	dev, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("xdp: looking up interface %q: %w", name, err)
	}
	return dev.Index, nil
}
