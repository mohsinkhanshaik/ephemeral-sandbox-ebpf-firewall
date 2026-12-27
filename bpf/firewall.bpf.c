// SPDX-License-Identifier: (MIT OR GPL-2.0)
//
// Per-sandbox egress firewall.
//
// Every sandbox gets its own cgroup v2 and its own copy of these programs and
// maps, so policies never leak between sandboxes. Enforcement happens at two
// layers:
//
//   1. Socket layer (cgroup/connect4, cgroup/sendmsg4, and the v6 variants):
//      denied connects fail fast with EPERM, which gives the workload a clear
//      error instead of a hanging SYN.
//   2. Packet layer (cgroup_skb/egress): a default-deny backstop for anything
//      that bypasses the socket hooks (raw sockets, ICMP, unconnected paths).
//
// Allowed destinations live in LPM tries keyed by {port, prefix}, one for IPv4
// and one for IPv6. Port 0 means "any port". A lookup tries the exact port
// first, then port 0. IPv4-mapped IPv6 destinations (dual-stack sockets) are
// checked against the IPv4 policy.
//
// Name-based policy: when the DNS proxy is on, every TCP/UDP connect or send
// to port 53 is redirected to sbx's filtering DNS proxy on loopback, whatever
// resolver the workload picked. The proxy only resolves allowed names and
// adds their addresses to the allow tries before it answers. The original
// destination is kept per socket, and cgroup/recvmsg4/6 rewrite the source
// of the proxy's replies back to it, so resolvers that check where an answer
// came from (glibc does) accept it.
//
// Devices: a third hook, cgroup/dev, limits which device nodes the sandbox can
// open. Without it a root workload could read or write the host's disks
// through /dev, whatever the mounts and the firewall say.
//
// In audit mode nothing is blocked: decisions that would have been denials are
// counted and reported with verdict "audit", which makes it easy to learn the
// policy a workload needs.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define VERDICT_DENY 0
#define VERDICT_ALLOW 1
#define VERDICT_AUDIT 2 // would have been denied; audit mode let it through

#define STAT_CONN_DENIED 0
#define STAT_CONN_ALLOWED 1
#define STAT_PKT_DROPPED 2
#define STAT_MAX 3

enum hook {
	HOOK_CONNECT4 = 1,
	HOOK_SENDMSG4 = 2,
	HOOK_CONNECT6 = 3,
	HOOK_SENDMSG6 = 4,
	HOOK_EGRESS = 5,
	HOOK_DEVICE = 6,
};

// LPM trie key. prefixlen counts bits of the data that follows it:
// 16 (port) + 16 (pad, always zero) + CIDR bits of addr.
struct lpm_key {
	__u32 prefixlen;
	__u16 port; // network byte order, 0 = any port
	__u16 pad;
	__u32 addr; // network byte order
};

struct lpm_key6 {
	__u32 prefixlen; // 32 + CIDR bits
	__u16 port;      // network byte order, 0 = any port
	__u16 pad;
	__u32 addr[4];   // network byte order
};

struct event {
	__u64 ts_ns;
	__u32 daddr; // IPv4, network byte order
	__u16 dport; // network byte order
	__u8 hook;
	__u8 verdict;
	__u8 proto;
	__u8 family; // 4 or 6
	__u8 pad[6];
	__u32 daddr6[4]; // IPv6, network byte order
};

struct settings {
	__u32 allow_icmp;
	__u32 log_allowed;
	__u32 allow_loopback;
	__u32 audit_only;
	__u32 dns_redirect; // 1 = send port-53 traffic to the DNS proxy
	__u32 dns_ip4;      // proxy address, network byte order (127.0.0.1)
	__u32 dns_ip6[4];   // proxy IPv6 address (::1), all zero = no IPv6 proxy
	__u16 dns_port;     // proxy port, network byte order
	__u16 guard_local_dns; // 1 = port 53 on loopback needs a rule of its own
};

// The destination a redirected DNS socket originally asked for.
struct dns_orig {
	__u32 ip4;
	__u32 ip6[4];
	__u16 port;
	__u16 family; // 4 or 6
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 8192);
} allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_key6);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 8192);
} allow_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u64); // socket cookie
	__type(value, struct dns_orig);
	__uint(max_entries, 4096);
} dns_orig_map SEC(".maps");

struct dev_key {
	__u32 type;  // BPF_DEVCG_DEV_BLOCK or BPF_DEVCG_DEV_CHAR
	__u32 major;
	__u32 minor; // ANY_MINOR = all
};

#define ANY_MINOR 0xffffffff

// Device nodes the sandbox may open; the value is a mask of BPF_DEVCG_ACC_*.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct dev_key);
	__type(value, __u32);
	__uint(max_entries, 1024);
} allow_dev SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct settings);
	__uint(max_entries, 1);
} settings_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, STAT_MAX);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Only used through a ring buffer pointer; this keeps it in BTF for bpf2go.
const struct event *unused_event __attribute__((unused));

static __always_inline struct settings *get_settings(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&settings_map, &key);
}

static __always_inline void count(__u32 idx)
{
	__u64 *c = bpf_map_lookup_elem(&stats, &idx);
	if (c)
		(*c)++; // per-CPU slot, no atomics needed
}

// The host's own resolver usually listens on loopback (systemd-resolved on
// 127.0.0.53). "Loopback is allowed" must not mean "DNS is allowed": a lookup
// carries data out in the name. So port 53 there needs a rule for port 53.
static __always_inline int guard_dns(struct settings *s, __u16 dport)
{
	return s && s->guard_local_dns && dport == bpf_htons(53);
}

static __always_inline int allowed_v4(struct settings *s, __u32 daddr, __u16 dport)
{
	struct lpm_key k = {
		.prefixlen = 64,
		.port = dport,
		.pad = 0,
		.addr = daddr,
	};

	if (bpf_map_lookup_elem(&allow_v4, &k))
		return 1;
	if (guard_dns(s, dport) && (daddr & bpf_htonl(0xff000000)) == bpf_htonl(0x7f000000))
		return 0;
	k.port = 0;
	return bpf_map_lookup_elem(&allow_v4, &k) != NULL;
}

static __always_inline int allowed_v6(struct settings *s, const __u32 addr[4], __u16 dport)
{
	struct lpm_key6 k = {
		.prefixlen = 32 + 128,
		.port = dport,
		.pad = 0,
	};

	k.addr[0] = addr[0];
	k.addr[1] = addr[1];
	k.addr[2] = addr[2];
	k.addr[3] = addr[3];
	if (bpf_map_lookup_elem(&allow_v6, &k))
		return 1;
	if (guard_dns(s, dport) && addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == bpf_htonl(1))
		return 0;
	k.port = 0;
	return bpf_map_lookup_elem(&allow_v6, &k) != NULL;
}

// ::ffff:a.b.c.d
static __always_inline int is_v4_mapped(const __u32 addr[4])
{
	return addr[0] == 0 && addr[1] == 0 && addr[2] == bpf_htonl(0x0000ffff);
}

static __always_inline void emit(__u8 hook, __u8 verdict, __u8 proto, __u8 family, __u32 daddr,
				 const __u32 *daddr6, __u16 dport)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return; // ring full: stats still count the decision

	e->ts_ns = bpf_ktime_get_ns();
	e->daddr = daddr;
	e->dport = dport;
	e->hook = hook;
	e->verdict = verdict;
	e->proto = proto;
	e->family = family;
	__builtin_memset(e->pad, 0, sizeof(e->pad));
	if (daddr6) {
		e->daddr6[0] = daddr6[0];
		e->daddr6[1] = daddr6[1];
		e->daddr6[2] = daddr6[2];
		e->daddr6[3] = daddr6[3];
	} else {
		__builtin_memset(e->daddr6, 0, sizeof(e->daddr6));
	}
	bpf_ringbuf_submit(e, 0);
}

// verdict turns a policy decision into the program's return value, honouring
// audit mode, and records it.
static __always_inline int verdict(int ok, struct settings *s, __u32 stat_ok, __u32 stat_bad, __u8 hook,
				   __u8 proto, __u8 family, __u32 daddr, const __u32 *daddr6, __u16 dport)
{
	int audit = s && s->audit_only;

	count(ok ? stat_ok : stat_bad);
	if (!ok)
		emit(hook, audit ? VERDICT_AUDIT : VERDICT_DENY, proto, family, daddr, daddr6, dport);
	else if (s && s->log_allowed)
		emit(hook, VERDICT_ALLOW, proto, family, daddr, daddr6, dport);
	return ok || audit;
}

static __always_inline int is_dns(struct bpf_sock_addr *ctx, struct settings *s)
{
	return s && s->dns_redirect && (__u16)ctx->user_port == bpf_htons(53) &&
	       (ctx->protocol == IPPROTO_UDP || ctx->protocol == IPPROTO_TCP);
}

static __always_inline void remember_dns(struct bpf_sock_addr *ctx, struct dns_orig *o)
{
	__u64 cookie = bpf_get_socket_cookie(ctx);

	bpf_map_update_elem(&dns_orig_map, &cookie, o, BPF_ANY);
}

static __always_inline int decide_v4(struct bpf_sock_addr *ctx, __u8 hook)
{
	struct settings *s = get_settings();
	__u32 daddr = ctx->user_ip4;
	__u16 dport = (__u16)ctx->user_port;
	int ok;

	if (is_dns(ctx, s)) {
		struct dns_orig o = {.ip4 = daddr, .port = dport, .family = 4};

		remember_dns(ctx, &o);
		ctx->user_ip4 = s->dns_ip4;
		ctx->user_port = s->dns_port;
		count(STAT_CONN_ALLOWED);
		return 1;
	}
	ok = allowed_v4(s, daddr, dport);
	return verdict(ok, s, STAT_CONN_ALLOWED, STAT_CONN_DENIED, hook, (__u8)ctx->protocol, 4, daddr, NULL,
		       dport);
}

static __always_inline int decide_v6(struct bpf_sock_addr *ctx, __u8 hook)
{
	struct settings *s = get_settings();
	__u32 daddr[4];
	__u16 dport = (__u16)ctx->user_port;
	int ok;

	daddr[0] = ctx->user_ip6[0];
	daddr[1] = ctx->user_ip6[1];
	daddr[2] = ctx->user_ip6[2];
	daddr[3] = ctx->user_ip6[3];
	if (is_dns(ctx, s)) {
		int mapped = is_v4_mapped(daddr);

		// A native IPv6 resolver needs the proxy's IPv6 listener; without
		// one, the query falls through to the normal policy.
		if (mapped || s->dns_ip6[0] | s->dns_ip6[1] | s->dns_ip6[2] | s->dns_ip6[3]) {
			struct dns_orig o = {.port = dport, .family = 6};

			o.ip6[0] = daddr[0];
			o.ip6[1] = daddr[1];
			o.ip6[2] = daddr[2];
			o.ip6[3] = daddr[3];
			remember_dns(ctx, &o);
			if (mapped) {
				ctx->user_ip6[3] = s->dns_ip4; // ::ffff:127.0.0.1
			} else {
				ctx->user_ip6[0] = s->dns_ip6[0];
				ctx->user_ip6[1] = s->dns_ip6[1];
				ctx->user_ip6[2] = s->dns_ip6[2];
				ctx->user_ip6[3] = s->dns_ip6[3];
			}
			ctx->user_port = s->dns_port;
			count(STAT_CONN_ALLOWED);
			return 1;
		}
	}
	if (is_v4_mapped(daddr))
		ok = allowed_v4(s, daddr[3], dport);
	else
		ok = allowed_v6(s, daddr, dport);

	return verdict(ok, s, STAT_CONN_ALLOWED, STAT_CONN_DENIED, hook, (__u8)ctx->protocol, 6, 0, daddr,
		       dport);
}

SEC("cgroup/connect4")
int sbx_connect4(struct bpf_sock_addr *ctx)
{
	return decide_v4(ctx, HOOK_CONNECT4);
}

SEC("cgroup/sendmsg4")
int sbx_sendmsg4(struct bpf_sock_addr *ctx)
{
	return decide_v4(ctx, HOOK_SENDMSG4);
}

SEC("cgroup/connect6")
int sbx_connect6(struct bpf_sock_addr *ctx)
{
	return decide_v6(ctx, HOOK_CONNECT6);
}

SEC("cgroup/sendmsg6")
int sbx_sendmsg6(struct bpf_sock_addr *ctx)
{
	return decide_v6(ctx, HOOK_SENDMSG6);
}

// Replies from the DNS proxy appear to come from the resolver the workload
// asked. recvmsg hooks cannot drop anything; they always return 1.
SEC("cgroup/recvmsg4")
int sbx_recvmsg4(struct bpf_sock_addr *ctx)
{
	struct settings *s = get_settings();
	struct dns_orig *o;
	__u64 cookie;

	if (!s || !s->dns_redirect || ctx->user_ip4 != s->dns_ip4 || (__u16)ctx->user_port != s->dns_port)
		return 1;
	cookie = bpf_get_socket_cookie(ctx);
	o = bpf_map_lookup_elem(&dns_orig_map, &cookie);
	if (o && o->family == 4) {
		ctx->user_ip4 = o->ip4;
		ctx->user_port = o->port;
	}
	return 1;
}

SEC("cgroup/recvmsg6")
int sbx_recvmsg6(struct bpf_sock_addr *ctx)
{
	struct settings *s = get_settings();
	struct dns_orig *o;
	__u32 a[4];
	__u64 cookie;

	if (!s || !s->dns_redirect || (__u16)ctx->user_port != s->dns_port)
		return 1;
	a[0] = ctx->user_ip6[0];
	a[1] = ctx->user_ip6[1];
	a[2] = ctx->user_ip6[2];
	a[3] = ctx->user_ip6[3];
	if (!(is_v4_mapped(a) && a[3] == s->dns_ip4) &&
	    !(a[0] == s->dns_ip6[0] && a[1] == s->dns_ip6[1] && a[2] == s->dns_ip6[2] && a[3] == s->dns_ip6[3]))
		return 1;
	cookie = bpf_get_socket_cookie(ctx);
	o = bpf_map_lookup_elem(&dns_orig_map, &cookie);
	if (o && o->family == 6) {
		ctx->user_ip6[0] = o->ip6[0];
		ctx->user_ip6[1] = o->ip6[1];
		ctx->user_ip6[2] = o->ip6[2];
		ctx->user_ip6[3] = o->ip6[3];
		ctx->user_port = o->port;
	}
	return 1;
}

static __always_inline int is_dns_proxy4(struct settings *s, __u32 daddr, __u16 dport)
{
	return s && s->dns_redirect && daddr == s->dns_ip4 && dport == s->dns_port;
}

static __always_inline int egress_v6(struct __sk_buff *skb, struct settings *s)
{
	struct ipv6hdr ip6h;
	__u32 dst[4];
	__u16 dport = 0;
	int ok = 0;

	if (bpf_skb_load_bytes(skb, 0, &ip6h, sizeof(ip6h)) < 0)
		goto drop;
	__builtin_memcpy(dst, &ip6h.daddr, sizeof(dst));

	if (ip6h.nexthdr == IPPROTO_TCP || ip6h.nexthdr == IPPROTO_UDP) {
		__u16 ports[2];

		if (bpf_skb_load_bytes(skb, sizeof(ip6h), ports, sizeof(ports)) < 0)
			goto drop;
		dport = ports[1];
		ok = is_v4_mapped(dst) ? allowed_v4(s, dst[3], dport) : allowed_v6(s, dst, dport);
		// Traffic to the DNS proxy, even with --no-loopback.
		if (!ok && s && s->dns_redirect && dport == s->dns_port && dst[0] == s->dns_ip6[0] &&
		    dst[1] == s->dns_ip6[1] && dst[2] == s->dns_ip6[2] && dst[3] == s->dns_ip6[3])
			ok = 1;
	} else if (ip6h.nexthdr == IPPROTO_ICMPV6) {
		ok = s && s->allow_icmp && allowed_v6(s, dst, 0);
	} else {
		// Extension headers or other protocols: we do not walk the header
		// chain, so only pass if the host is allowed on every port.
		ok = allowed_v6(s, dst, 0);
	}
	if (ok)
		return 1;
	count(STAT_PKT_DROPPED);
	emit(HOOK_EGRESS, (s && s->audit_only) ? VERDICT_AUDIT : VERDICT_DENY, ip6h.nexthdr, 6, 0, dst, dport);
	return s && s->audit_only;

drop:
	count(STAT_PKT_DROPPED);
	return s && s->audit_only;
}

SEC("cgroup_skb/egress")
int sbx_egress(struct __sk_buff *skb)
{
	struct settings *s = get_settings();
	struct iphdr iph;
	__u16 dport = 0;
	int ok = 0;

	if (skb->protocol == bpf_htons(ETH_P_IPV6))
		return egress_v6(skb, s);
	if (skb->protocol != bpf_htons(ETH_P_IP))
		return 1;

	if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0)
		goto drop;

	if (iph.frag_off & bpf_htons(0x1FFF)) {
		// Non-first fragment: no L4 header. Only pass if the host is
		// allowed on every port.
		ok = allowed_v4(s, iph.daddr, 0);
	} else if (iph.protocol == IPPROTO_TCP || iph.protocol == IPPROTO_UDP) {
		__u32 off = (__u32)iph.ihl * 4;
		__u16 ports[2];

		if (off < sizeof(iph) || off > 60)
			goto drop;
		if (bpf_skb_load_bytes(skb, off, ports, sizeof(ports)) < 0)
			goto drop;
		dport = ports[1];
		ok = allowed_v4(s, iph.daddr, dport) || is_dns_proxy4(s, iph.daddr, dport);
	} else if (iph.protocol == IPPROTO_ICMP) {
		ok = s && s->allow_icmp && allowed_v4(s, iph.daddr, 0);
	}

	if (ok)
		return 1;

	count(STAT_PKT_DROPPED);
	emit(HOOK_EGRESS, (s && s->audit_only) ? VERDICT_AUDIT : VERDICT_DENY, iph.protocol, 4, iph.daddr, NULL,
	     dport);
	return s && s->audit_only;

drop:
	count(STAT_PKT_DROPPED);
	return s && s->audit_only;
}

SEC("cgroup/dev")
int sbx_device(struct bpf_cgroup_dev_ctx *ctx)
{
	__u32 access = ctx->access_type >> 16;
	struct dev_key k = {
		.type = ctx->access_type & 0xffff,
		.major = ctx->major,
		.minor = ctx->minor,
	};
	struct event *e;
	__u32 *mask;

	mask = bpf_map_lookup_elem(&allow_dev, &k);
	if (mask && (*mask & access) == access)
		return 1;
	k.minor = ANY_MINOR;
	mask = bpf_map_lookup_elem(&allow_dev, &k);
	if (mask && (*mask & access) == access)
		return 1;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		__builtin_memset(e, 0, sizeof(*e));
		e->ts_ns = bpf_ktime_get_ns();
		e->hook = HOOK_DEVICE;
		e->verdict = VERDICT_DENY;
		e->proto = ctx->access_type & 0xffff;
		e->daddr6[0] = ctx->major;
		e->daddr6[1] = ctx->minor;
		e->daddr6[2] = access;
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

char _license[] SEC("license") = "Dual MIT/GPL";
