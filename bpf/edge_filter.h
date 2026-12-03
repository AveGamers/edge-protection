/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/* Shared type definitions for the edge XDP filter.
 *
 * These structs cross the kernel/userspace boundary. bpf2go derives the Go
 * types from the BTF generated out of this header, so the two sides cannot
 * drift apart silently.
 */
#ifndef EDGE_FILTER_H
#define EDGE_FILTER_H

/* Verdicts, as recorded in statistics and flow samples. Distinct from the
 * kernel's XDP_* actions: in dry-run mode we record VERDICT_DROP while still
 * returning XDP_PASS. */
enum edge_verdict {
	VERDICT_PASS = 0,
	VERDICT_DROP = 1,
};

/* Why a packet was judged the way it was. Every drop must be attributable —
 * an operator asking "why did this player get blocked" needs an answer. */
enum edge_reason {
	REASON_NONE = 0,
	REASON_BLOCKLIST,       /* source is on the blocklist            */
	REASON_MALFORMED,       /* truncated or nonsensical headers      */
	REASON_PORT_CLOSED,     /* no service on this port               */
	REASON_SYN_RATE,        /* per-IP SYN rate exceeded              */
	REASON_UDP_RATE,        /* per-IP UDP rate exceeded              */
	REASON_RAKNET_INVALID,  /* not valid RakNet on a Bedrock port    */
	REASON__MAX,
};

/* Statistics counters. Indices are stable; append only, never reorder —
 * userspace and dashboards refer to them by position. */
enum edge_stat {
	STAT_PKTS_TOTAL = 0,
	STAT_PKTS_PASSED,
	STAT_PKTS_DROPPED,       /* actually dropped (enforce mode only) */
	STAT_WOULD_DROP,         /* judged drop-worthy, incl. dry-run    */
	STAT_BLOCKLIST_HIT,
	STAT_MALFORMED,
	STAT_PORT_CLOSED,
	STAT_SYN_RATE,
	STAT_UDP_RATE,
	STAT_RAKNET_INVALID,
	STAT_RAKNET_VALIDATED,
	STAT_IPV4,
	STAT_IPV6,
	STAT_NON_IP,
	STAT_EVENTS_LOST,        /* ring buffer was full                 */
	STAT__MAX,
};

/* Operating mode. Every rule starts its life in dry-run: it counts what it
 * would have done without touching a packet. Only after the counters have
 * been watched against real traffic does it get to drop anything. */
enum edge_mode {
	MODE_DRYRUN  = 0,
	MODE_ENFORCE = 1,
};

/* Config flags. */
#define EDGE_FLAG_DROP_UNLISTED  (1U << 0)  /* drop traffic to unknown ports */
#define EDGE_FLAG_SAMPLE_PASSES  (1U << 1)  /* sample accepted flows too     */

/* Port flags, per protected service port. */
#define PORT_FLAG_RAKNET   (1U << 0)  /* validate RakNet framing        */
#define PORT_FLAG_SYN_RATE (1U << 1)  /* apply the per-IP SYN limit     */
#define PORT_FLAG_UDP_RATE (1U << 2)  /* apply the per-IP UDP limit     */

struct edge_config {
	__u32 mode;         /* enum edge_mode                              */
	__u32 flags;        /* EDGE_FLAG_*                                 */
	__u32 syn_rate;     /* sustained SYNs per second, per source       */
	__u32 syn_burst;    /* burst allowance, per source                 */
	__u32 udp_rate;     /* sustained UDP packets per second, per source*/
	__u32 udp_burst;
	__u32 sample_every; /* emit 1 in N flow samples; 0 disables        */
	__u32 _pad;
};

/* Blocklist entry. */
struct edge_block {
	__u64 expires_ns;   /* bpf_ktime_get_ns deadline; 0 means forever  */
	__u32 reason;       /* what put it here                            */
	__u32 _pad;
};

/* LPM trie keys. prefixlen must come first — the kernel requires it. */
struct edge_lpm_v4 {
	__u32 prefixlen;
	__u8  addr[4];
};

struct edge_lpm_v6 {
	__u32 prefixlen;
	__u8  addr[16];
};

/* Protected service port. */
struct edge_port_key {
	__u16 port;         /* host byte order                             */
	__u8  proto;        /* IPPROTO_TCP / IPPROTO_UDP                   */
	__u8  _pad;
};

struct edge_port_value {
	__u32 flags;        /* PORT_FLAG_*                                 */
};

/* Token bucket, one per source address.
 *
 * Tokens are scaled by TOKEN_SCALE so a refill computed from nanoseconds does
 * not truncate to zero between closely spaced packets.
 *
 * Deliberately without a bpf_spin_lock: the kernel only permits spin locks in
 * HASH, ARRAY and the *_STORAGE map types, not in LRU maps
 * (kernel/bpf/syscall.c, map_check_btf). LRU eviction matters more here than
 * exactness — under a spoofed-source flood the key space is unbounded, and a
 * plain HASH would simply fill up and stop admitting new sources, which is
 * the failure mode an attacker wants.
 *
 * The read-modify-write below is therefore racy across CPUs. The consequence
 * is bounded and acceptable: two CPUs updating the same source concurrently
 * may let one extra packet through or refill slightly twice. It cannot leak an
 * unbounded amount of traffic, because every update writes an absolute token
 * count derived from the current timestamp rather than accumulating.
 */
#define TOKEN_SCALE 1000

struct edge_bucket {
	__u64 last_ns;
	__u64 tokens;       /* scaled by TOKEN_SCALE                       */
	__u64 dropped;      /* packets this source lost to rate limiting   */
};

/* A sampled flow, delivered to userspace through the ring buffer.
 *
 * Deliberately small and fixed-size: this is the input to traffic analysis,
 * and it must stay cheap enough to emit under attack. */
struct edge_event {
	__u64 ts_ns;
	__u8  saddr[16];    /* IPv4 lives in the first four bytes          */
	__u16 sport;
	__u16 dport;
	__u32 pkt_len;
	__u8  family;       /* 4 or 6                                      */
	__u8  proto;
	__u8  verdict;      /* enum edge_verdict                           */
	__u8  reason;       /* enum edge_reason                            */
	__u8  tcp_flags;
	__u8  _pad[3];
};

#endif /* EDGE_FILTER_H */
