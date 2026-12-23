// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Leshiy-AEGIS Server-Side TCP Window Clamping & Auto-Unclamping (eBPF sock_ops)
 *
 * Threat mitigated (2026 DPI / TSPU):
 *   Unmodified mobile and desktop clients (including stock Android and iOS
 *   without root/jailbreak) send their TLS ClientHello in a single large TCP
 *   segment (or 1-2 segments for X25519MLKEM768 PQ handshakes). Stateful DPI
 *   middleboxes inspect the first segment(s) for SNI/ALPN/JA4 fingerprints.
 *
 * How this program defeats DPI from the server side:
 *   1. BPF_SOCK_OPS_TCP_LISTEN_CB (optional, via aegis_cfg.listen_mss):
 *        If listen_mss is set (e.g. 128 or 256 bytes, >= 88B Linux TCP_MIN_MSS),
 *        applies TCP_MAXSEG on the listening socket so SYN-ACK advertises a
 *        small client->server MSS. Note: this ONLY constrains client->server
 *        segments; server->client download still uses the client's full MSS.
 *   2. BPF_SOCK_OPS_RWND_INIT (during SYN-ACK generation):
 *        Clamps the initial advertised TCP receive window to `init_rwnd_pkts`
 *        (default: 1 packet instead of Linux's default 10) right inside the
 *        SYN-ACK before the client transmits its first ClientHello byte.
 *   3. BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB (3-way handshake complete on target
 *      port 443 / configured port):
 *        Applies `bpf_setsockopt(IPPROTO_TCP, TCP_WINDOW_CLAMP, &clamp_wsize)`
 *        (default: 1280 bytes; kernel enforces floor >= SOCK_MIN_RCVBUF/2)
 *        WITHOUT touching SO_RCVBUF (so Linux DRS receive-buffer autotuning
 *        stays intact). Enables per-socket receive/RTT/RTO callbacks ONLY
 *        while the socket is in the clamped handshake phase.
 *   4. Auto-Unclamp (`wssize_fixer` on server side):
 *        Inside BPF_SOCK_OPS_PARSE_HDR_OPT_CB (every received TCP packet on
 *        Linux 5.10+), BPF_SOCK_OPS_RTT_CB (fallback on older kernels), and
 *        BPF_SOCK_OPS_RTO_CB (stall-prevention failsafe):
 *        As soon as >= `unclamp_after_bytes` (default: 2048 B, i.e. ClientHello
 *        complete) have been received — OR the server has already sent its TLS
 *        ServerHello flight (`data_segs_out >= 2 && received >= 256`) — OR an
 *        RTO triggers — restores `TCP_WINDOW_CLAMP` to `restore_wsize`
 *        (default: 4 MiB) and clears all per-packet BPF callback flags so the
 *        rest of the connection runs at full line speed with ZERO BPF overhead.
 *
 * Self-contained Linux UAPI BPF ABI definitions:
 *   Compiles cleanly out-of-the-box on Ubuntu 24.04 / Debian / Alpine without
 *   needing `vmlinux.h`, `libbpf-dev`, or arch-specific `-I/usr/include/<arch>`:
 *
 *     clang -O2 -g -Wall -Wextra -Werror -target bpf \
 *         -c aegis_wsize_desync.bpf.c -o aegis_wsize_desync.bpf.o
 *
 * Load & attach (cgroup v2):
 *   bpftool prog load aegis_wsize_desync.bpf.o /sys/fs/bpf/aegis_wsize_desync \
 *       pinmaps /sys/fs/bpf/aegis_wsize
 *   bpftool cgroup attach /sys/fs/cgroup sock_ops pinned /sys/fs/bpf/aegis_wsize_desync
 */

/* ==========================================================================
 * Self-contained Linux UAPI BPF/TCP types (ABI-checked via _Static_assert)
 * ========================================================================== */

typedef unsigned char      __u8;
typedef unsigned short     __u16;
typedef unsigned int       __u32;
typedef unsigned long long __u64;
typedef signed int         __s32;
typedef signed long long   __s64;

#define NULL ((void *)0)

#define SEC(name)       __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, v) int (*name)[v]
#define __type(name, v) typeof(v) *name

#define __bpf_md_ptr(type, name) \
	union {                  \
		type name;       \
		__u64 :64;       \
	} __attribute__((aligned(8)))

/* Address families & socket/TCP options (Linux UAPI) */
#define AF_INET          2
#define AF_INET6         10
#define IPPROTO_TCP      6
#define TCP_MAXSEG       2
#define TCP_WINDOW_CLAMP 10

/* Linux UAPI enum bpf_map_type (subset used here) */
enum bpf_map_type {
	BPF_MAP_TYPE_ARRAY        = 2,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_SK_STORAGE   = 24,
};

/* Linux UAPI BPF map & local-storage flags */
#define BPF_F_NO_PREALLOC            (1U << 0)
#define BPF_SK_STORAGE_GET_F_CREATE  (1ULL << 0)

/* Linux UAPI enum bpf_func_id (subset used here) */
enum bpf_func_id {
	BPF_FUNC_map_lookup_elem       = 1,
	BPF_FUNC_setsockopt            = 49,
	BPF_FUNC_sock_ops_cb_flags_set = 59,
	BPF_FUNC_sk_storage_get        = 107,
};

/* Linux UAPI bpf_sock_ops_cb_flags bits */
enum {
	BPF_SOCK_OPS_RTO_CB_FLAG               = (1 << 0),
	BPF_SOCK_OPS_RETRANS_CB_FLAG           = (1 << 1),
	BPF_SOCK_OPS_STATE_CB_FLAG             = (1 << 2),
	BPF_SOCK_OPS_RTT_CB_FLAG               = (1 << 3),
	BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG = (1 << 4),
};

/* Linux UAPI BPF sock_ops operators */
enum {
	BPF_SOCK_OPS_VOID                   = 0,
	BPF_SOCK_OPS_TIMEOUT_INIT           = 1,
	BPF_SOCK_OPS_RWND_INIT              = 2,
	BPF_SOCK_OPS_TCP_CONNECT_CB         = 3,
	BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB  = 4,
	BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB = 5,
	BPF_SOCK_OPS_NEEDS_ECN              = 6,
	BPF_SOCK_OPS_BASE_RTT               = 7,
	BPF_SOCK_OPS_RTO_CB                 = 8,
	BPF_SOCK_OPS_RETRANS_CB             = 9,
	BPF_SOCK_OPS_STATE_CB               = 10,
	BPF_SOCK_OPS_TCP_LISTEN_CB          = 11,
	BPF_SOCK_OPS_RTT_CB                 = 12,
	BPF_SOCK_OPS_PARSE_HDR_OPT_CB       = 13,
};

struct bpf_sock;

/* Exact Linux UAPI struct bpf_sock_ops (uapi/linux/bpf.h) */
struct bpf_sock_ops {
	__u32 op;
	union {
		__u32 args[4];
		__u32 reply;
		__u32 replylong[4];
	};
	__u32 family;
	__u32 remote_ip4;
	__u32 local_ip4;
	__u32 remote_ip6[4];
	__u32 local_ip6[4];
	__u32 remote_port;           /* Network byte order */
	__u32 local_port;            /* Host byte order */
	__u32 is_fullsock;
	__u32 snd_cwnd;
	__u32 srtt_us;
	__u32 bpf_sock_ops_cb_flags;
	__u32 state;
	__u32 rtt_min;
	__u32 snd_ssthresh;
	__u32 rcv_nxt;
	__u32 snd_nxt;
	__u32 snd_una;
	__u32 mss_cache;
	__u32 ecn_flags;
	__u32 rate_delivered;
	__u32 rate_interval_us;
	__u32 packets_out;
	__u32 retrans_out;
	__u32 total_retrans;
	__u32 segs_in;
	__u32 data_segs_in;
	__u32 segs_out;
	__u32 data_segs_out;
	__u32 lost_out;
	__u32 sacked_out;
	__u32 sk_txhash;
	__u64 bytes_received;
	__u64 bytes_acked;
	__bpf_md_ptr(struct bpf_sock *, sk);
	__bpf_md_ptr(void *, skb_data);
	__bpf_md_ptr(void *, skb_data_end);
	__u32 skb_len;
	__u32 skb_tcp_flags;
	__u64 skb_hwtstamp;
};

/* Compile-time UAPI ABI verification against Linux kernel struct bpf_sock_ops */
_Static_assert(sizeof(struct bpf_sock_ops) == 224, "bpf_sock_ops size mismatch");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, op) == 0, "op offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, reply) == 4, "reply offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, family) == 20, "family offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, local_port) == 68, "local_port offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, is_fullsock) == 72, "is_fullsock offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, bpf_sock_ops_cb_flags) == 84, "cb_flags offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, segs_in) == 140, "segs_in offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, data_segs_out) == 152, "data_segs_out offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, bytes_received) == 168, "bytes_received offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, sk) == 184, "sk offset");
_Static_assert(__builtin_offsetof(struct bpf_sock_ops, skb_hwtstamp) == 216, "skb_hwtstamp offset");

/* ==========================================================================
 * BPF Helper Declarations
 * ========================================================================== */

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
	(void *)BPF_FUNC_map_lookup_elem;

static long (*bpf_setsockopt)(struct bpf_sock_ops *bpf_socket, int level,
			      int optname, void *optval, int optlen) =
	(void *)BPF_FUNC_setsockopt;

static long (*bpf_sock_ops_cb_flags_set)(struct bpf_sock_ops *bpf_sock,
					 int argval) =
	(void *)BPF_FUNC_sock_ops_cb_flags_set;

static void *(*bpf_sk_storage_get)(void *map, void *sk, void *value,
				   __u64 flags) =
	(void *)BPF_FUNC_sk_storage_get;

/* ==========================================================================
 * AEGIS Configuration, State & Telemetry Maps (BTF SEC(".maps"))
 * ========================================================================== */

/* Built-in defaults (applied whenever corresponding aegis_cfg[0] field == 0). */
#define AEGIS_DEFAULT_PORT           443U
#define AEGIS_DEFAULT_INIT_RWND_PKTS 1U
#define AEGIS_DEFAULT_CLAMP_WSIZE    1280U    /* bytes; kernel floors at SOCK_MIN_RCVBUF/2 */
#define AEGIS_DEFAULT_RESTORE_WSIZE  4194304U /* 4 MiB; restores full BDP scaling */
#define AEGIS_DEFAULT_UNCLAMP_BYTES  2048U    /* ~2 KiB: ClientHello finished */
#define AEGIS_MIN_HANDSHAKE_BYTES    256U     /* compact non-PQ ClientHello floor */
#define AEGIS_MIN_VALID_MSS          88U      /* Linux kernel TCP_MIN_MSS */
#define AEGIS_MAX_VALID_MSS          1460U

/* Flags for aegis_wsize_cfg.flags */
#define AEGIS_CFG_FLAG_DISABLED      (1U << 0) /* Bypass clamping without detaching */

/*
 * Runtime configuration stored at index 0 of `aegis_cfg`.
 * Zero-initialized by the kernel on load -> safe defaults activate immediately.
 * Update live via `bpftool map update` without detaching or restarting leshiy.
 */
struct aegis_wsize_cfg {
	__u32 target_port;         /* Host byte order; 0 => 443 */
	__u32 alt_port;            /* Optional second port (host byte order); 0 => disabled */
	__u32 init_rwnd_pkts;      /* SYN-ACK initial rwnd in packets; 0 => 1 */
	__u32 clamp_wsize;         /* Initial TCP_WINDOW_CLAMP in bytes; 0 => 1280 */
	__u32 restore_wsize;       /* Restored TCP_WINDOW_CLAMP in bytes; 0 => 4194304 */
	__u32 unclamp_after_bytes; /* Unclamp once bytes_received >= threshold; 0 => 2048 */
	__u32 listen_mss;          /* Optional TCP_MAXSEG on LISTEN socket (88..1460); 0 => off */
	__u32 flags;               /* Bit 0: AEGIS_CFG_FLAG_DISABLED */
};

/* Per-socket handshake state stored in kernel sk_storage (auto-freed on close). */
struct aegis_sk_ctx {
	__u64 initial_bytes;       /* bytes_received snapshot at PASSIVE_ESTABLISHED */
	__u32 clamped;             /* 1 while TCP_WINDOW_CLAMP is tight, 0 after restore */
	__u32 restore_wsize;       /* Cached restore window size for fast unclamp */
	__u32 unclamp_after_bytes; /* Cached unclamp threshold in bytes */
	__u32 _pad;
};

/* Per-CPU telemetry counters for operational verification via bpftool. */
struct aegis_wsize_stats {
	__u64 listen_mss_applied;
	__u64 rwnd_init_hits;
	__u64 passive_clamps;
	__u64 window_restores;
	__u64 rto_restores;
	__u64 setsockopt_errors;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct aegis_wsize_cfg);
} aegis_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct aegis_sk_ctx);
} aegis_sk_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct aegis_wsize_stats);
} aegis_stats SEC(".maps");

/* ==========================================================================
 * Helper Logic
 * ========================================================================== */

static __always_inline struct aegis_wsize_stats *get_stats(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&aegis_stats, &key);
}

static __always_inline void load_effective_cfg(struct aegis_wsize_cfg *out)
{
	__u32 key = 0;
	struct aegis_wsize_cfg *cfg = bpf_map_lookup_elem(&aegis_cfg, &key);

	out->target_port         = AEGIS_DEFAULT_PORT;
	out->alt_port            = 0;
	out->init_rwnd_pkts      = AEGIS_DEFAULT_INIT_RWND_PKTS;
	out->clamp_wsize         = AEGIS_DEFAULT_CLAMP_WSIZE;
	out->restore_wsize       = AEGIS_DEFAULT_RESTORE_WSIZE;
	out->unclamp_after_bytes = AEGIS_DEFAULT_UNCLAMP_BYTES;
	out->listen_mss          = 0;
	out->flags               = 0;

	if (!cfg)
		return;

	if (cfg->target_port != 0)
		out->target_port = cfg->target_port;
	if (cfg->alt_port != 0)
		out->alt_port = cfg->alt_port;
	if (cfg->init_rwnd_pkts != 0)
		out->init_rwnd_pkts = cfg->init_rwnd_pkts;
	if (cfg->clamp_wsize != 0)
		out->clamp_wsize = cfg->clamp_wsize;
	if (cfg->restore_wsize != 0)
		out->restore_wsize = cfg->restore_wsize;
	if (cfg->unclamp_after_bytes != 0)
		out->unclamp_after_bytes = cfg->unclamp_after_bytes;
	if (cfg->listen_mss >= AEGIS_MIN_VALID_MSS &&
	    cfg->listen_mss <= AEGIS_MAX_VALID_MSS)
		out->listen_mss = cfg->listen_mss;
	out->flags = cfg->flags;
}

static __always_inline int is_target_port(const struct bpf_sock_ops *skops,
					  const struct aegis_wsize_cfg *cfg)
{
	/* bpf_sock_ops.local_port is stored in HOST byte order. */
	__u32 lport = skops->local_port;

	if (lport == cfg->target_port)
		return 1;
	if (cfg->alt_port != 0 && lport == cfg->alt_port)
		return 1;
	return 0;
}

static __always_inline void restore_window_and_disarm(
	struct bpf_sock_ops *skops,
	struct aegis_sk_ctx *ctx,
	struct aegis_wsize_stats *st,
	int from_rto)
{
	__u32 restore_val = ctx->restore_wsize;
	int clear_mask;
	int next_flags;
	long err;

	if (restore_val < 65536U)
		restore_val = AEGIS_DEFAULT_RESTORE_WSIZE;

	err = bpf_setsockopt(skops, IPPROTO_TCP, TCP_WINDOW_CLAMP,
			     &restore_val, sizeof(restore_val));
	if (err < 0) {
		if (st)
			st->setsockopt_errors++;
	} else {
		if (st) {
			st->window_restores++;
			if (from_rto)
				st->rto_restores++;
		}
	}

	ctx->clamped = 0;

	/*
	 * Disarm all per-packet / per-RTT / RTO callbacks so bulk data transfer
	 * incurs ZERO eBPF invocations for the remainder of the connection.
	 */
	clear_mask = BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG |
		     BPF_SOCK_OPS_RTT_CB_FLAG |
		     BPF_SOCK_OPS_RTO_CB_FLAG;
	next_flags = (int)(skops->bpf_sock_ops_cb_flags & ~clear_mask);
	bpf_sock_ops_cb_flags_set(skops, next_flags);
}

static __always_inline void handle_listen(struct bpf_sock_ops *skops,
					  const struct aegis_wsize_cfg *cfg,
					  struct aegis_wsize_stats *st)
{
	__u32 mss = cfg->listen_mss;
	long err;

	if (mss == 0 || !skops->is_fullsock)
		return;

	err = bpf_setsockopt(skops, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss));
	if (err == 0) {
		if (st)
			st->listen_mss_applied++;
	} else {
		if (st)
			st->setsockopt_errors++;
	}
}

static __always_inline void handle_rwnd_init(struct bpf_sock_ops *skops,
					     const struct aegis_wsize_cfg *cfg,
					     struct aegis_wsize_stats *st)
{
	/*
	 * Returning a small packet count (default: 1) inside SYN-ACK forces the
	 * client's initial advertised receive window to stay minimal before it
	 * even begins transmitting the TLS ClientHello.
	 */
	skops->reply = cfg->init_rwnd_pkts;
	if (st)
		st->rwnd_init_hits++;
}

static __always_inline void handle_passive_established(
	struct bpf_sock_ops *skops,
	const struct aegis_wsize_cfg *cfg,
	struct aegis_wsize_stats *st)
{
	struct bpf_sock *sk = skops->sk;
	struct aegis_sk_ctx *ctx;
	__u32 clamp_val = cfg->clamp_wsize;
	int desired_flags;
	long err;

	if (!skops->is_fullsock || !sk)
		return;

	err = bpf_setsockopt(skops, IPPROTO_TCP, TCP_WINDOW_CLAMP,
			     &clamp_val, sizeof(clamp_val));
	if (err < 0) {
		if (st)
			st->setsockopt_errors++;
		return;
	}

	ctx = bpf_sk_storage_get(&aegis_sk_state, sk, NULL,
				 BPF_SK_STORAGE_GET_F_CREATE);
	if (!ctx) {
		/* Fail open: never leave a socket permanently clamped if storage alloc fails. */
		__u32 restore_val = cfg->restore_wsize;
		bpf_setsockopt(skops, IPPROTO_TCP, TCP_WINDOW_CLAMP,
			       &restore_val, sizeof(restore_val));
		return;
	}

	ctx->initial_bytes       = skops->bytes_received;
	ctx->clamped             = 1;
	ctx->restore_wsize       = cfg->restore_wsize;
	ctx->unclamp_after_bytes = cfg->unclamp_after_bytes;

	/*
	 * Enable per-packet header callback (Linux 5.10+) for immediate
	 * sub-RTT unclamping as soon as ClientHello bytes arrive, plus RTT and
	 * RTO callbacks as guaranteed fallbacks.
	 */
	desired_flags = (int)(skops->bpf_sock_ops_cb_flags |
			      BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG |
			      BPF_SOCK_OPS_RTT_CB_FLAG |
			      BPF_SOCK_OPS_RTO_CB_FLAG);
	err = bpf_sock_ops_cb_flags_set(skops, desired_flags);
	if (err > 0) {
		/* Older kernel (<5.10) rejected PARSE_ALL_HDR_OPT_CB_FLAG; fallback cleanly. */
		int fallback_flags = (int)(skops->bpf_sock_ops_cb_flags |
					   BPF_SOCK_OPS_RTT_CB_FLAG |
					   BPF_SOCK_OPS_RTO_CB_FLAG);
		bpf_sock_ops_cb_flags_set(skops, fallback_flags);
	}

	if (st)
		st->passive_clamps++;
}

static __always_inline void handle_maybe_unclamp(
	struct bpf_sock_ops *skops,
	struct aegis_wsize_stats *st,
	int from_rto,
	int from_rtt)
{
	struct bpf_sock *sk = skops->sk;
	struct aegis_sk_ctx *ctx;
	__u64 received;

	if (!skops->is_fullsock || !sk)
		return;

	ctx = bpf_sk_storage_get(&aegis_sk_state, sk, NULL, 0);
	if (!ctx || !ctx->clamped)
		return;

	/* Fail-safe: on any RTO while clamped, restore immediately to avoid stalls. */
	if (from_rto) {
		restore_window_and_disarm(skops, ctx, st, 1);
		return;
	}

	received = (skops->bytes_received >= ctx->initial_bytes)
		       ? (skops->bytes_received - ctx->initial_bytes)
		       : skops->bytes_received;

	/*
	 * Unclamp triggers (server-side wssize_fixer):
	 *   (a) Client has delivered >= unclamp_after_bytes (default 2048 B)
	 *       -> full ClientHello (including PQ X25519MLKEM768) received.
	 *   (b) Server has already transmitted >= 2 data segments (ServerHello
	 *       + EncryptedExtensions/Certificate/Finished) after receiving a
	 *       compact ClientHello (>= 256 B) -> handshake already succeeded.
	 *   (c) On RTT callback, once >= 6 segments have arrived -> safety net
	 *       for older kernels without PARSE_ALL_HDR_OPT_CB_FLAG.
	 */
	if (received >= ctx->unclamp_after_bytes ||
	    (skops->data_segs_out >= 2 && received >= AEGIS_MIN_HANDSHAKE_BYTES) ||
	    (from_rtt && skops->segs_in >= 6)) {
		restore_window_and_disarm(skops, ctx, st, 0);
	}
}

/* ==========================================================================
 * Entrypoint
 * ========================================================================== */

SEC("sockops")
int aegis_wsize_desync(struct bpf_sock_ops *skops)
{
	struct aegis_wsize_cfg cfg;
	struct aegis_wsize_stats *st;
	__u32 family = skops->family;

	if (family != AF_INET && family != AF_INET6)
		return 1;

	load_effective_cfg(&cfg);
	if (cfg.flags & AEGIS_CFG_FLAG_DISABLED)
		return 1;

	if (!is_target_port(skops, &cfg))
		return 1;

	st = get_stats();

	switch (skops->op) {
	case BPF_SOCK_OPS_TCP_LISTEN_CB:
		handle_listen(skops, &cfg, st);
		break;

	case BPF_SOCK_OPS_RWND_INIT:
		handle_rwnd_init(skops, &cfg, st);
		break;

	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		handle_passive_established(skops, &cfg, st);
		break;

	case BPF_SOCK_OPS_PARSE_HDR_OPT_CB:
		handle_maybe_unclamp(skops, st, 0, 0);
		break;

	case BPF_SOCK_OPS_RTT_CB:
		handle_maybe_unclamp(skops, st, 0, 1);
		break;

	case BPF_SOCK_OPS_RTO_CB:
		handle_maybe_unclamp(skops, st, 1, 0);
		break;

	default:
		break;
	}

	/*
	 * Returning 1 tells the cgroup sock_ops dispatcher to honor skops->reply
	 * (returning 0 would abort with -EPERM and discard skops->reply).
	 */
	return 1;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
