package xdp

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"

	"github.com/AveGamers/edge-protection/bpf"
	"github.com/AveGamers/edge-protection/internal/netutil"
)

// Mirrors of the enums in bpf/edge_filter.h. Keep the two in step: the values
// are positional and a mismatch would silently mislabel every statistic.
const (
	ModeDryRun  uint32 = 0
	ModeEnforce uint32 = 1
)

// Config flags, mirroring EDGE_FLAG_* in bpf/edge_filter.h.
const (
	FlagDropUnlisted uint32 = 1 << 0
	FlagSamplePasses uint32 = 1 << 1
)

// Port flags, mirroring PORT_FLAG_* in bpf/edge_filter.h.
const (
	PortFlagRakNet  uint32 = 1 << 0
	PortFlagSynRate uint32 = 1 << 1
	PortFlagUDPRate uint32 = 1 << 2
)

// Reasons a packet was judged drop-worthy, mirroring enum edge_reason.
const (
	ReasonNone uint8 = iota
	ReasonBlocklist
	ReasonMalformed
	ReasonPortClosed
	ReasonSynRate
	ReasonUDPRate
	ReasonRakNetInvalid
)

// ReasonName renders a reason for logs and dashboards.
func ReasonName(r uint8) string {
	switch r {
	case ReasonNone:
		return "none"
	case ReasonBlocklist:
		return "blocklist"
	case ReasonMalformed:
		return "malformed"
	case ReasonPortClosed:
		return "port-closed"
	case ReasonSynRate:
		return "syn-rate"
	case ReasonUDPRate:
		return "udp-rate"
	case ReasonRakNetInvalid:
		return "raknet-invalid"
	default:
		return fmt.Sprintf("unknown(%d)", r)
	}
}

// Config is the filter's runtime configuration.
//
// The json tags are load-bearing: this struct is served verbatim on
// /api/xdp/status and the dashboard reads the lower-cased names. Without the
// tags Go marshals "Enforce", the SPA reads undefined, and the filter shows as
// "Dry-Run" no matter its real mode — while Prometheus (reading the map) shows
// enforce. That split is exactly the bug these tags close.
type Config struct {
	// Enforce switches from counting to dropping. Everything starts in
	// dry-run and only moves here once its counters have been watched.
	Enforce bool `json:"enforce"`

	// DropUnlisted drops traffic to ports with no policy entry. Off by
	// default: an allowlist in XDP would take SSH with it the moment someone
	// forgot an entry.
	DropUnlisted bool `json:"dropUnlisted"`

	// SamplePasses emits samples for accepted flows too, subsampled by
	// SampleEvery. Off by default — under load these are the overwhelming
	// majority and would drown the analysis.
	SamplePasses bool `json:"samplePasses"`

	// SynRate and SynBurst limit TCP connection attempts per source address.
	// Zero disables the limiter.
	SynRate  uint32 `json:"synRate"`
	SynBurst uint32 `json:"synBurst"`

	// UDPRate and UDPBurst do the same for UDP datagrams. Zero disables it.
	UDPRate  uint32 `json:"udpRate"`
	UDPBurst uint32 `json:"udpBurst"`

	// SampleEvery emits one in N pass samples. Zero disables sampling
	// entirely, including for drops.
	SampleEvery uint32 `json:"sampleEvery"`
}

// UpdateConfig applies change to the current configuration under a lock, so
// writers owning different fields (posture, the sampler, the API) do not undo
// each other. It only serialises callers sharing this Loader.
func (l *Loader) UpdateConfig(change func(*Config)) error {
	l.cfgMu.Lock()
	defer l.cfgMu.Unlock()
	c, err := l.Config()
	if err != nil {
		return err
	}
	change(&c)
	return l.SetConfig(c)
}

// SetConfig writes the configuration into the filter. It takes effect on the
// next packet; the program is not reloaded, so no rate-limit state is lost.
func (l *Loader) SetConfig(c Config) error {
	var flags uint32
	if c.DropUnlisted {
		flags |= FlagDropUnlisted
	}
	if c.SamplePasses {
		flags |= FlagSamplePasses
	}
	mode := ModeDryRun
	if c.Enforce {
		mode = ModeEnforce
	}

	val := bpf.EdgeFilterEdgeConfig{
		Mode:        mode,
		Flags:       flags,
		SynRate:     c.SynRate,
		SynBurst:    c.SynBurst,
		UdpRate:     c.UDPRate,
		UdpBurst:    c.UDPBurst,
		SampleEvery: c.SampleEvery,
	}
	if err := l.maps().EdgeConfigMap.Put(uint32(0), &val); err != nil {
		return fmt.Errorf("xdp: writing config: %w", err)
	}
	return nil
}

// Config reads the configuration currently in effect.
func (l *Loader) Config() (Config, error) {
	var raw bpf.EdgeFilterEdgeConfig
	if err := l.maps().EdgeConfigMap.Lookup(uint32(0), &raw); err != nil {
		return Config{}, fmt.Errorf("xdp: reading config: %w", err)
	}
	return Config{
		Enforce:      raw.Mode == ModeEnforce,
		DropUnlisted: raw.Flags&FlagDropUnlisted != 0,
		SamplePasses: raw.Flags&FlagSamplePasses != 0,
		SynRate:      raw.SynRate,
		SynBurst:     raw.SynBurst,
		UDPRate:      raw.UdpRate,
		UDPBurst:     raw.UdpBurst,
		SampleEvery:  raw.SampleEvery,
	}, nil
}

// ---------------------------------------------------------------------------
// Blocklist
// ---------------------------------------------------------------------------

// Block adds a prefix to the blocklist.
//
// A ttl of zero blocks permanently. Otherwise the entry stops matching once it
// expires, even before anything reaps it — expiry is checked in the data path,
// so a forgotten entry cannot keep somebody blocked indefinitely.
//
// Feeds, edge-sentry, proposals and operators share the tries, so a block never
// shortens an existing entry for the same prefix: if that entry lasts at least
// as long, nothing is written. Entries for other prefixes are left alone.
func (l *Loader) Block(prefix netip.Prefix, ttl time.Duration, reason uint8) error {
	prefix, err := netutil.NormalizePrefix(prefix)
	if err != nil {
		return fmt.Errorf("xdp: %w", err)
	}

	now, err := ktime()
	if err != nil {
		return err
	}
	var expires uint64
	if ttl > 0 {
		expires = now + uint64(ttl.Nanoseconds())
	}
	val := bpf.EdgeFilterEdgeBlock{ExpiresNs: expires, Reason: uint32(reason)}

	cur, found, err := l.lookup(prefix)
	if err != nil {
		return fmt.Errorf("xdp: looking up %s: %w", prefix, err)
	}
	// The trie returns values, not keys: the entry found may be a broader one.
	// When it outlasts the new block, write only if this exact prefix has no
	// entry yet. A one-bit-shorter lookup tells them apart unless both hold the
	// same value; then NoExist decides, which kernels before 6.13 ignore.
	flags := ebpf.UpdateAny
	if found && outlasts(cur.ExpiresNs, expires, now) {
		exact, err := l.isExact(prefix, cur)
		if err != nil {
			return fmt.Errorf("xdp: looking up %s: %w", prefix, err)
		}
		if exact {
			return nil
		}
		flags = ebpf.UpdateNoExist
	}

	addr := prefix.Addr()
	if addr.Is4() {
		key := bpf.EdgeFilterEdgeLpmV4{Prefixlen: uint32(prefix.Bits()), Addr: addr.As4()}
		err = l.maps().BlocklistV4.Update(&key, &val, flags)
	} else {
		key := bpf.EdgeFilterEdgeLpmV6{Prefixlen: uint32(prefix.Bits()), Addr: addr.As16()}
		err = l.maps().BlocklistV6.Update(&key, &val, flags)
	}
	if errors.Is(err, ebpf.ErrKeyExist) {
		return nil
	}
	return wrapPut(err, prefix)
}

// lookup returns the longest entry covering prefix whose length does not
// exceed it: the exact entry if one exists, else the nearest broader one.
func (l *Loader) lookup(prefix netip.Prefix) (bpf.EdgeFilterEdgeBlock, bool, error) {
	var val bpf.EdgeFilterEdgeBlock
	var err error
	addr := prefix.Addr()
	if addr.Is4() {
		key := bpf.EdgeFilterEdgeLpmV4{Prefixlen: uint32(prefix.Bits()), Addr: addr.As4()}
		err = l.maps().BlocklistV4.Lookup(&key, &val)
	} else {
		key := bpf.EdgeFilterEdgeLpmV6{Prefixlen: uint32(prefix.Bits()), Addr: addr.As16()}
		err = l.maps().BlocklistV6.Lookup(&key, &val)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return val, false, nil
	}
	return val, err == nil, err
}

// isExact reports whether cur, found by lookup(prefix), is the entry for prefix
// itself: the lookup one bit shorter finds nothing or something else. Equal
// values are ambiguous and read as not exact.
func (l *Loader) isExact(prefix netip.Prefix, cur bpf.EdgeFilterEdgeBlock) (bool, error) {
	if prefix.Bits() == 0 {
		return true, nil
	}
	parent, found, err := l.lookup(netip.PrefixFrom(prefix.Addr(), prefix.Bits()-1).Masked())
	if err != nil {
		return false, err
	}
	return !found || parent != cur, nil
}

// outlasts reports whether an existing deadline covers at least as long as a
// new one. Zero means permanent; a deadline at or before now has expired.
func outlasts(existing, next, now uint64) bool {
	if existing != 0 && existing <= now {
		return false
	}
	if existing == 0 {
		return true
	}
	return next != 0 && existing >= next
}

// Unblock removes a prefix. Removing something that was never there is not an
// error — callers reconciling a desired state should not have to check first.
func (l *Loader) Unblock(prefix netip.Prefix) error {
	prefix, err := netutil.NormalizePrefix(prefix)
	if err != nil {
		return fmt.Errorf("xdp: %w", err)
	}
	addr := prefix.Addr()

	if addr.Is4() {
		key := bpf.EdgeFilterEdgeLpmV4{Prefixlen: uint32(prefix.Bits()), Addr: addr.As4()}
		err = l.maps().BlocklistV4.Delete(&key)
	} else {
		key := bpf.EdgeFilterEdgeLpmV6{Prefixlen: uint32(prefix.Bits()), Addr: addr.As16()}
		err = l.maps().BlocklistV6.Delete(&key)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// Contains reports whether addr is currently blocked — by an exact entry or any
// covering prefix. It is a single kernel LPM lookup with the full address, so
// the trie does the longest-prefix match; expiry is honoured exactly as the data
// path does, so an entry past its TTL reads as not blocked.
//
// Cheap enough to call per address (one map lookup, no userspace scan of the
// whole trie), which is what lets the proposer and the top-talker view hide
// addresses that are already handled.
func (l *Loader) Contains(addr netip.Addr) (bool, error) {
	addr = addr.Unmap()
	var val bpf.EdgeFilterEdgeBlock
	var err error
	if addr.Is4() {
		key := bpf.EdgeFilterEdgeLpmV4{Prefixlen: 32, Addr: addr.As4()}
		err = l.maps().BlocklistV4.Lookup(&key, &val)
	} else {
		key := bpf.EdgeFilterEdgeLpmV6{Prefixlen: 128, Addr: addr.As16()}
		err = l.maps().BlocklistV6.Lookup(&key, &val)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if val.ExpiresNs != 0 {
		now, kerr := ktime()
		if kerr != nil {
			return false, kerr
		}
		if val.ExpiresNs <= now {
			return false, nil // still in the trie but expired; the data path ignores it too
		}
	}
	return true, nil
}

// BlockEntry is one blocklist record as read back from the kernel.
type BlockEntry struct {
	Prefix  netip.Prefix
	Expires time.Duration // remaining time; zero means permanent
	Reason  uint8
	Expired bool
}

// Blocklist returns every entry in both tries.
func (l *Loader) Blocklist() ([]BlockEntry, error) {
	now, err := ktime()
	if err != nil {
		return nil, err
	}

	var out []BlockEntry

	var k4 bpf.EdgeFilterEdgeLpmV4
	var v bpf.EdgeFilterEdgeBlock
	it := l.maps().BlocklistV4.Iterate()
	for it.Next(&k4, &v) {
		out = append(out, blockEntry(netip.PrefixFrom(netip.AddrFrom4(k4.Addr), int(k4.Prefixlen)), v, now))
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("xdp: iterating IPv4 blocklist: %w", err)
	}

	var k6 bpf.EdgeFilterEdgeLpmV6
	it = l.maps().BlocklistV6.Iterate()
	for it.Next(&k6, &v) {
		out = append(out, blockEntry(netip.PrefixFrom(netip.AddrFrom16(k6.Addr), int(k6.Prefixlen)), v, now))
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("xdp: iterating IPv6 blocklist: %w", err)
	}
	return out, nil
}

func blockEntry(p netip.Prefix, v bpf.EdgeFilterEdgeBlock, now uint64) BlockEntry {
	e := BlockEntry{Prefix: p, Reason: uint8(v.Reason)}
	switch {
	case v.ExpiresNs == 0:
		// permanent
	case v.ExpiresNs <= now:
		e.Expired = true
	default:
		e.Expires = time.Duration(v.ExpiresNs - now)
	}
	return e
}

// ReapExpired removes entries whose deadline has passed.
//
// Purely housekeeping: expired entries already stop matching in the data path.
// This keeps the tries from growing without bound under a churn of short bans.
func (l *Loader) ReapExpired() (int, error) {
	entries, err := l.Blocklist()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if !e.Expired {
			continue
		}
		// Re-read: the prefix may have been blocked again since the scan.
		cur, found, err := l.lookup(e.Prefix)
		if err != nil {
			return n, err
		}
		now, err := ktime()
		if err != nil {
			return n, err
		}
		if !found || cur.ExpiresNs == 0 || cur.ExpiresNs > now {
			continue
		}
		if err := l.Unblock(e.Prefix); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Protected ports
// ---------------------------------------------------------------------------

// Protocol numbers, for SetPort.
const (
	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17
)

// SetPort declares a port as a protected service and sets its policy.
func (l *Loader) SetPort(port uint16, proto uint8, flags uint32) error {
	key := bpf.EdgeFilterEdgePortKey{Port: port, Proto: proto}
	val := bpf.EdgeFilterEdgePortValue{Flags: flags}
	if err := l.maps().ProtectedPorts.Put(&key, &val); err != nil {
		return fmt.Errorf("xdp: setting policy for port %d/%d: %w", port, proto, err)
	}
	return nil
}

// DeletePort removes a port's policy, returning it to "not our business".
func (l *Loader) DeletePort(port uint16, proto uint8) error {
	key := bpf.EdgeFilterEdgePortKey{Port: port, Proto: proto}
	err := l.maps().ProtectedPorts.Delete(&key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// PortPolicy is one protected port as configured.
type PortPolicy struct {
	Port  uint16
	Proto uint8
	Flags uint32
}

// Ports lists the configured port policies.
func (l *Loader) Ports() ([]PortPolicy, error) {
	var (
		out []PortPolicy
		k   bpf.EdgeFilterEdgePortKey
		v   bpf.EdgeFilterEdgePortValue
	)
	it := l.maps().ProtectedPorts.Iterate()
	for it.Next(&k, &v) {
		out = append(out, PortPolicy{Port: k.Port, Proto: k.Proto, Flags: v.Flags})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("xdp: iterating port policies: %w", err)
	}
	return out, nil
}

func wrapPut(err error, prefix netip.Prefix) error {
	if err != nil {
		return fmt.Errorf("xdp: blocking %s: %w", prefix, err)
	}
	return nil
}
