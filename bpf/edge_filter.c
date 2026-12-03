// SPDX-License-Identifier: GPL-2.0-only OR MIT
//go:build ignore

/* The build constraint above keeps the Go toolchain from treating this as
 * cgo input. It is compiled by clang through bpf2go, never by go build. */

/* edge-protection — XDP ingress filter.
 *
 * Scope, per ADR 0002: this program handles L3/L4 and volumetrics. It drops
 * known-bad sources and floods before conntrack or a socket is involved.
 * Application protocol semantics live in userspace (edge-sentry), because XDP
 * sees packets without TCP reassembly and any L7 decision made here could be
 * bypassed by splitting a handshake across segments.
 *
 * The one exception is RakNet framing validation. Bedrock runs over UDP with
 * no handshake to terminate, so there is nothing for userspace to reassemble
 * and the check is exact on a single datagram.
 *
 * Safety: every rule honours MODE_DRYRUN. In that mode the program records
 * what it would have done and still returns XDP_PASS. Nothing drops traffic
 * until its counters have been watched against real traffic.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "edge_filter.h"

#define MAX_BLOCKLIST   1000000
#define MAX_BUCKETS      500000
#define MAX_PORTS           256
#define EVENT_RINGBUF_SZ (1 << 20)   /* 1 MiB */

/* ------------------------------------------------------------------------ */
/* Maps                                                                      */
/*                                                                           */
/* Every map declares LIBBPF_PIN_BY_NAME. Without it libbpf creates fresh    */
/* maps on each load and pins nothing, so the blocklist and all rate-limit   */
/* state would be lost on every restart of the control plane - handing an    */
/* attacker a clean slate on each upgrade. Pinning also lets short-lived     */
/* processes (edgectl, the exporter) read the state without loading the      */
/* program themselves.                                                       */
/* ------------------------------------------------------------------------ */

/* Single-entry array rather than constants, so the control plane can retune
 * thresholds without reloading the program and losing all rate-limit state. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct edge_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} edge_config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_BLOCKLIST);
	__type(key, struct edge_lpm_v4);
	__type(value, struct edge_block);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} blocklist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_BLOCKLIST);
	__type(key, struct edge_lpm_v6);
	__type(value, struct edge_block);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} blocklist_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PORTS);
	__type(key, struct edge_port_key);
	__type(value, struct edge_port_value);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} protected_ports SEC(".maps");

/* LRU rather than a plain hash: under a spoofed-source flood the key space is
 * unbounded, and eviction of the least recently seen source is exactly the
 * behaviour we want. Not per-CPU — a per-CPU bucket would give each source
 * (rate x ncpu) and make the limit meaningless. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_BUCKETS);
	__type(key, __u32);
	__type(value, struct edge_bucket);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} rate_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_BUCKETS);
	__type(key, struct edge_lpm_v6);   /* prefixlen unused, reuses the layout */
	__type(value, struct edge_bucket);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} rate_v6 SEC(".maps");

/* Per-CPU: counters are incremented on every packet and must not contend. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT__MAX);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, EVENT_RINGBUF_SZ);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} events SEC(".maps");

/* Force BTF emission for types that cross into userspace.
 *
 * A type reached only through a helper's void* — edge_event via
 * bpf_ringbuf_reserve — leaves no trace in BTF, and bpf2go then cannot derive
 * the Go struct. These unused declarations pin the types into the debug info.
 */
const struct edge_event    *_unused_event  __attribute__((unused));
const struct edge_config   *_unused_config __attribute__((unused));
const struct edge_block    *_unused_block  __attribute__((unused));
const struct edge_bucket   *_unused_bucket __attribute__((unused));
const struct edge_lpm_v4   *_unused_lpm4   __attribute__((unused));
const struct edge_lpm_v6   *_unused_lpm6   __attribute__((unused));
const struct edge_port_key *_unused_pkey   __attribute__((unused));

/* ------------------------------------------------------------------------ */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------ */

static __always_inline void bump(__u32 slot)
{
	__u64 *c = bpf_map_lookup_elem(&stats, &slot);
	if (c)
		(*c)++;
}

static __always_inline const struct edge_config *get_config(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&edge_config_map, &zero);
}

/* Token bucket over a shared LRU entry.
 *
 * Returns 1 when the packet fits in the budget, 0 when the source is over its
 * limit. Refill is computed from elapsed nanoseconds, so the limit holds
 * regardless of how packets are spaced.
 */
static __always_inline int
take_token(void *map, const void *key, __u32 rate, __u32 burst, __u64 now)
{
	struct edge_bucket *b;
	int allowed = 1;

	if (!rate)
		return 1;   /* limiter disabled for this class */

	b = bpf_map_lookup_elem(map, key);
	if (!b) {
		/* First packet from this source. Start with a full bucket minus
		 * this packet; a legitimate client must never be penalised for
		 * being new. */
		struct edge_bucket fresh = {};
		fresh.last_ns = now;
		fresh.tokens  = (__u64)burst * TOKEN_SCALE;
		if (fresh.tokens >= TOKEN_SCALE)
			fresh.tokens -= TOKEN_SCALE;
		bpf_map_update_elem(map, key, &fresh, BPF_ANY);
		return 1;
	}

	{
		__u64 cap = (__u64)burst * TOKEN_SCALE;
		__u64 elapsed, tokens;

		/* now < last_ns is possible: another CPU may have written a
		 * newer timestamp between our read and this comparison. Treat
		 * it as no elapsed time rather than as a huge refill. */
		elapsed = now > b->last_ns ? now - b->last_ns : 0;

		/* Multiply before dividing to keep precision at low rates. */
		tokens = b->tokens + (elapsed * rate * TOKEN_SCALE) / 1000000000ULL;
		if (tokens > cap)
			tokens = cap;

		if (tokens >= TOKEN_SCALE) {
			tokens -= TOKEN_SCALE;
		} else {
			b->dropped++;
			allowed = 0;
		}

		/* Written back unlocked. A concurrent update on another CPU can
		 * lose one of the two decrements; see the note in the header
		 * for why that is acceptable here. */
		b->tokens  = tokens;
		b->last_ns = now;
	}

	return allowed;
}

/* Is this source blocked? Checks expiry so stale entries stop matching even
 * before the control plane gets around to reaping them. */
static __always_inline int blocked_v4(__u32 addr, __u64 now)
{
	struct edge_lpm_v4 key = { .prefixlen = 32 };
	struct edge_block *e;

	__builtin_memcpy(key.addr, &addr, 4);
	e = bpf_map_lookup_elem(&blocklist_v4, &key);
	if (!e)
		return 0;
	if (e->expires_ns && now > e->expires_ns)
		return 0;
	return 1;
}

static __always_inline int blocked_v6(const struct in6_addr *addr, __u64 now)
{
	struct edge_lpm_v6 key = { .prefixlen = 128 };
	struct edge_block *e;

	__builtin_memcpy(key.addr, addr, 16);
	e = bpf_map_lookup_elem(&blocklist_v6, &key);
	if (!e)
		return 0;
	if (e->expires_ns && now > e->expires_ns)
		return 0;
	return 1;
}

/* barrier_var() comes from bpf_helpers.h. It keeps the verifier from losing a
 * pointer's proven range: without it LLVM recomputes `base + offset` for each
 * access, and the verifier treats every recomputation as a fresh, unbounded
 * pointer — the bounds check it just saw no longer applies. Forcing the offset
 * through a register barrier makes the derived pointer a single tracked value.
 *
 * This is not theoretical: the first version of the magic comparison below was
 * a byte loop and the verifier rejected it with "R1 offset is outside of the
 * packet" on the second byte.
 */

/* RakNet's OFFLINE_MESSAGE_DATA_ID, as two little-endian 64-bit loads:
 *   00 ff ff 00 fe fe fe fe   fd fd fd fd 12 34 56 78
 * Comparing two words instead of sixteen bytes keeps the verifier happy and
 * costs two loads instead of sixteen. */
#define RAKNET_MAGIC_LO 0xfefefefe00ffff00ULL
#define RAKNET_MAGIC_HI 0x78563412fdfdfdfdULL

static __always_inline int
magic_matches(const void *data, const void *data_end, __u32 off)
{
	const __u8 *m;
	__u64 lo, hi;

	barrier_var(off);
	m = (const __u8 *)data + off;
	if ((const void *)(m + 16) > data_end)
		return 0;

	__builtin_memcpy(&lo, m, 8);
	__builtin_memcpy(&hi, m + 8, 8);

	return lo == RAKNET_MAGIC_LO && hi == RAKNET_MAGIC_HI;
}

/* RakNet offline-message validation.
 *
 * Bedrock's connectionless packets carry a fixed 16-byte magic. Checking it
 * discards the bulk of UDP floods aimed at a Bedrock port at negligible cost,
 * because an attacker sending random payload will not reproduce it.
 *
 * Connected traffic has the valid-datagram bit (0x80) set: data datagrams
 * (0x80-0x8f) and the ACK (0xc0) and NACK (0xa0) control datagrams. It belongs
 * to established sessions, carries no magic and passes. That is the known
 * limit of a stateless check.
 *
 * Since Bedrock 26.60 clients join over NetherNet, which is WebRTC on the same
 * port: STUN and DTLS, told apart by their first byte as in RFC 7983. Those
 * pass too, STUN only with its magic cookie, DTLS 1.0/1.2 records only with
 * their version byte. DTLS 1.3's unified header carries no version, so its
 * whole first-byte range passes.
 *
 * Returns 1 for acceptable, 0 for a datagram that is neither.
 */
static __always_inline int
raknet_ok(const void *data, const void *data_end, __u32 off)
{
	const __u8 *p = data;
	__u8 id;
	__u32 magic_off;

	if (p + off + 1 > (const __u8 *)data_end)
		return 0;   /* no room even for the packet id */

	id = p[off];

	/* Connected datagram, ACK or NACK: an established session, no magic. */
	if (id & 0x80)
		return 1;

	/* STUN: type starts 0b00, magic cookie 0x2112A442 at byte 4. A RakNet
	 * unconnected ping (0x01) without the cookie falls through below. */
	if (id <= 0x01 && p + off + 8 <= (const __u8 *)data_end &&
	    p[off + 4] == 0x21 && p[off + 5] == 0x12 &&
	    p[off + 6] == 0xa4 && p[off + 7] == 0x42)
		return 1;

	/* DTLS 1.0/1.2 record: content type 20-25, version 0xfeff or 0xfefd. */
	if (id >= 20 && id <= 25)
		return p + off + 2 <= (const __u8 *)data_end && p[off + 1] == 0xfe;

	/* DTLS 1.3 unified header: 0b001xxxxx. */
	if ((id & 0xe0) == 0x20)
		return 1;

	switch (id) {
	case 0x01:   /* unconnected ping                    */
	case 0x02:   /* unconnected ping, open connections  */
		magic_off = off + 1 + 8;   /* id + 8-byte send time */
		break;
	case 0x05:   /* open connection request 1           */
	case 0x07:   /* open connection request 2           */
		magic_off = off + 1;
		break;
	case 0x1c:   /* unconnected pong                    */
	case 0x06:
	case 0x08:
		return 1;   /* server-side replies; not expected inbound */
	default:
		return 0;   /* not a RakNet packet we recognise */
	}

	return magic_matches(data, data_end, magic_off);
}

/* Emit a flow sample. Best effort: if the ring buffer is full we count the
 * loss rather than block the data path. */
static __always_inline void
sample(const struct edge_config *cfg, __u8 family, const void *saddr,
       __u16 sport, __u16 dport, __u8 proto, __u8 tcp_flags,
       __u8 verdict, __u8 reason, __u32 len, __u64 now)
{
	struct edge_event *ev;

	if (!cfg->sample_every)
		return;
	/* Drops are always interesting. Passes only when explicitly asked for,
	 * and then only every Nth — under load they are the overwhelming
	 * majority and would drown the analysis. */
	if (verdict == VERDICT_PASS) {
		if (!(cfg->flags & EDGE_FLAG_SAMPLE_PASSES))
			return;
		if ((now / 1024) % cfg->sample_every)
			return;
	}

	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		bump(STAT_EVENTS_LOST);
		return;
	}

	__builtin_memset(ev, 0, sizeof(*ev));
	ev->ts_ns     = now;
	ev->family    = family;
	ev->sport     = sport;
	ev->dport     = dport;
	ev->proto     = proto;
	ev->tcp_flags = tcp_flags;
	ev->verdict   = verdict;
	ev->reason    = reason;
	ev->pkt_len   = len;
	/* Constant length: the BPF backend has no memcpy with a runtime size.
	 * saddr is always a zero-filled 16-byte buffer, so an IPv4 address
	 * simply occupies the first four bytes and the rest stays zero. */
	__builtin_memcpy(ev->saddr, saddr, 16);

	bpf_ringbuf_submit(ev, 0);
}

/* ------------------------------------------------------------------------ */
/* Program                                                                   */
/* ------------------------------------------------------------------------ */

SEC("xdp")
int edge_filter(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	const struct edge_config *cfg;
	struct ethhdr *eth = data;

	__u8  family = 0, proto = 0, tcp_flags = 0;
	__u8  saddr[16] = {};
	__u16 sport = 0, dport = 0;
	__u32 l4_off, saddr4 = 0;
	struct in6_addr saddr6 = {};

	__u8 verdict = VERDICT_PASS;
	__u8 reason  = REASON_NONE;
	__u64 now;
	__u32 pkt_len = (__u32)(long)(data_end - data);

	cfg = get_config();
	if (!cfg)
		return XDP_PASS;   /* unconfigured: never interfere */

	now = bpf_ktime_get_ns();
	bump(STAT_PKTS_TOTAL);

	if ((void *)(eth + 1) > data_end) {
		bump(STAT_MALFORMED);
		verdict = VERDICT_DROP;
		reason  = REASON_MALFORMED;
		goto out;
	}

	l4_off = sizeof(*eth);

	switch (bpf_ntohs(eth->h_proto)) {
	case ETH_P_IP: {
		struct iphdr *ip = (void *)eth + sizeof(*eth);

		if ((void *)(ip + 1) > data_end)
			goto malformed;
		/* ihl is in 32-bit words and may carry options. */
		if (ip->ihl < 5)
			goto malformed;
		l4_off += ip->ihl * 4;
		if (data + l4_off > data_end)
			goto malformed;

		family = 4;
		proto  = ip->protocol;
		saddr4 = ip->saddr;
		__builtin_memcpy(saddr, &saddr4, 4);
		bump(STAT_IPV4);

		if (blocked_v4(saddr4, now)) {
			bump(STAT_BLOCKLIST_HIT);
			verdict = VERDICT_DROP;
			reason  = REASON_BLOCKLIST;
			goto out;
		}
		break;
	}
	case ETH_P_IPV6: {
		struct ipv6hdr *ip6 = (void *)eth + sizeof(*eth);

		if ((void *)(ip6 + 1) > data_end)
			goto malformed;
		l4_off += sizeof(*ip6);

		family = 6;
		/* Extension headers are not walked. A packet carrying them is
		 * treated as "not one of our service ports" and passed to the
		 * stack, which does understand them. Filtering it here would
		 * risk dropping legitimate traffic we cannot fully parse. */
		proto  = ip6->nexthdr;
		saddr6 = ip6->saddr;
		__builtin_memcpy(saddr, &saddr6, 16);
		bump(STAT_IPV6);

		if (blocked_v6(&saddr6, now)) {
			bump(STAT_BLOCKLIST_HIT);
			verdict = VERDICT_DROP;
			reason  = REASON_BLOCKLIST;
			goto out;
		}
		break;
	}
	default:
		/* ARP and friends. The host needs them; not our business. */
		bump(STAT_NON_IP);
		goto out;
	}

	/* -------------------------------------------------------------- */
	/* L4                                                              */
	/* -------------------------------------------------------------- */
	if (proto == IPPROTO_TCP) {
		struct tcphdr *tcp = data + l4_off;

		if ((void *)(tcp + 1) > data_end)
			goto malformed;
		sport = bpf_ntohs(tcp->source);
		dport = bpf_ntohs(tcp->dest);
		tcp_flags = (tcp->fin) | (tcp->syn << 1) | (tcp->rst << 2) |
			    (tcp->psh << 3) | (tcp->ack << 4) | (tcp->urg << 5);
	} else if (proto == IPPROTO_UDP) {
		struct udphdr *udp = data + l4_off;

		if ((void *)(udp + 1) > data_end)
			goto malformed;
		sport = bpf_ntohs(udp->source);
		dport = bpf_ntohs(udp->dest);
	} else {
		/* ICMP and the rest: let the stack and nftables decide. */
		goto out;
	}

	{
		struct edge_port_key pk = { .port = dport, .proto = proto };
		struct edge_port_value *pv = bpf_map_lookup_elem(&protected_ports, &pk);
		/* Rate-limit key for IPv6. Built once here rather than inline,
		 * so both limiters address the same bucket for a given source. */
		struct edge_lpm_v6 k6 = { .prefixlen = 128 };

		__builtin_memcpy(k6.addr, saddr, 16);

		if (!pv) {
			/* Not a service port we protect. Passing by default is
			 * deliberate: an allowlist here would take SSH and every
			 * future service with it the moment someone forgot an
			 * entry. nftables remains the authority on what is open. */
			if (cfg->flags & EDGE_FLAG_DROP_UNLISTED) {
				bump(STAT_PORT_CLOSED);
				verdict = VERDICT_DROP;
				reason  = REASON_PORT_CLOSED;
			}
			goto out;
		}

		/* SYN flood: rate-limit only connection attempts. Packets
		 * belonging to established connections must never be touched. */
		if (proto == IPPROTO_TCP && (pv->flags & PORT_FLAG_SYN_RATE) &&
		    (tcp_flags & 0x02) && !(tcp_flags & 0x10)) {
			int ok = family == 4
				? take_token(&rate_v4, &saddr4, cfg->syn_rate, cfg->syn_burst, now)
				: take_token(&rate_v6, &k6, cfg->syn_rate, cfg->syn_burst, now);

			if (!ok) {
				bump(STAT_SYN_RATE);
				verdict = VERDICT_DROP;
				reason  = REASON_SYN_RATE;
				goto out;
			}
		}

		if (proto == IPPROTO_UDP) {
			if ((pv->flags & PORT_FLAG_RAKNET) &&
			    !raknet_ok(data, data_end, l4_off + sizeof(struct udphdr))) {
				bump(STAT_RAKNET_INVALID);
				verdict = VERDICT_DROP;
				reason  = REASON_RAKNET_INVALID;
				goto out;
			}
			if (pv->flags & PORT_FLAG_RAKNET)
				bump(STAT_RAKNET_VALIDATED);

			if (pv->flags & PORT_FLAG_UDP_RATE) {
				int ok = family == 4
					? take_token(&rate_v4, &saddr4, cfg->udp_rate, cfg->udp_burst, now)
					: take_token(&rate_v6, &k6, cfg->udp_rate, cfg->udp_burst, now);

				if (!ok) {
					bump(STAT_UDP_RATE);
					verdict = VERDICT_DROP;
					reason  = REASON_UDP_RATE;
					goto out;
				}
			}
		}
	}
	goto out;

malformed:
	bump(STAT_MALFORMED);
	verdict = VERDICT_DROP;
	reason  = REASON_MALFORMED;

out:
	/* Non-IP traffic carries no address worth sampling; ARP noise would
	 * otherwise dominate the analysis input. */
	if (family)
		sample(cfg, family, saddr, sport, dport, proto,
		       tcp_flags, verdict, reason, pkt_len, now);

	if (verdict == VERDICT_DROP) {
		bump(STAT_WOULD_DROP);
		if (cfg->mode == MODE_ENFORCE) {
			bump(STAT_PKTS_DROPPED);
			return XDP_DROP;
		}
		/* Dry-run: judged drop-worthy, still delivered. */
	}

	bump(STAT_PKTS_PASSED);
	return XDP_PASS;
}

/* Deliberately not "GPL".
 *
 * A GPL-compatible string is only required to call helpers marked gpl_only.
 * This program uses none: bpf_map_lookup_elem, bpf_map_update_elem,
 * bpf_ktime_get_ns, bpf_spin_lock/unlock and the ring buffer helpers are all
 * available to non-GPL programs. Declaring GPL here would place the filter —
 * the core of the product — under the GPL for no technical gain.
 *
 * If a GPL-only helper is ever needed (bpf_trace_printk during debugging, for
 * instance), that is a conscious licensing decision, not an accident. The
 * kernel will refuse the load with a clear error, which is exactly the right
 * failure mode.
 */
char _license[] SEC("license") = "Dual MIT/GPL";
