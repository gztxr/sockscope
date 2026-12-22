// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// Per-socket traffic accounting. Every hook runs on the exit of a kernel
// send/receive function, so we count the bytes that were really transferred
// and still know which process asked for them.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include <stdbool.h>

#define AF_INET 2
#define AF_INET6 10
#define PROTO_TCP 6
#define PROTO_UDP 17
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7
#define MSG_PEEK 0x2
#define MSG_ERRQUEUE 0x2000

// Only the fields we read. CO-RE rewrites the offsets at load time to match
// the running kernel, which is why no generated vmlinux.h is needed.
struct in6_addr_min {
	__u8 b[16];
};

struct sock_common {
	__be32 skc_daddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr_min skc_v6_daddr;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
} __attribute__((preserve_access_index));

struct msghdr {
	void *msg_name;
	int msg_namelen;
} __attribute__((preserve_access_index));

// Keep both structs in sync with src/source/ebpf.rs.
struct flow_key {
	__u64 sk;
	__u8 raddr[16]; // IPv4 is stored as ::ffff:a.b.c.d
	__u16 rport;
	__u16 proto;
	__u32 pad;
};

struct flow {
	__u64 tx;
	__u64 rx;
	__u64 start_ns;
	__u64 last_ns;
	__u32 pid;
	__u16 lport;
	__u16 closed;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct flow_key);
	__type(value, struct flow);
} flows SEC(".maps");

static __always_inline void map_v4(__u8 *dst, __u32 addr)
{
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(dst + 12, &addr, 4);
}

static __always_inline void key_from_sock(struct flow_key *key, struct sock *sk, __u16 proto)
{
	key->sk = (__u64)sk;
	key->proto = proto;
	key->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET6)
		bpf_core_read(key->raddr, 16, &sk->__sk_common.skc_v6_daddr);
	else
		map_v4(key->raddr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
}

// Unconnected UDP sockets carry the peer in the message, not in the socket.
static __always_inline void key_from_msg(struct flow_key *key, struct msghdr *msg)
{
	__u8 sa[24] = {};
	void *name = BPF_CORE_READ(msg, msg_name);
	__u16 family, port;

	if (!name || bpf_probe_read_kernel(sa, 16, name))
		return;
	__builtin_memcpy(&family, sa, 2);
	__builtin_memcpy(&port, sa + 2, 2);

	if (family == AF_INET) {
		__u32 addr;

		__builtin_memcpy(&addr, sa + 4, 4);
		__builtin_memset(key->raddr, 0, 16);
		map_v4(key->raddr, addr);
	} else if (family == AF_INET6) {
		if (bpf_probe_read_kernel(key->raddr, 16, name + 8))
			return;
	} else {
		return;
	}
	key->rport = bpf_ntohs(port);
}

static __always_inline void new_flow(struct flow_key *key, struct sock *sk, __u64 tx, __u64 rx)
{
	struct flow f = {};

	f.tx = tx;
	f.rx = rx;
	f.start_ns = f.last_ns = bpf_ktime_get_ns();
	f.pid = bpf_get_current_pid_tgid() >> 32;
	f.lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	bpf_get_current_comm(f.comm, sizeof(f.comm));
	bpf_map_update_elem(&flows, key, &f, BPF_ANY);
}

static __always_inline int account(void *ctx, struct sock *sk, struct msghdr *msg, __u16 proto,
				   bool sending)
{
	struct flow_key key = {};
	struct flow *f;
	__u64 ret = 0;
	__u16 lport;
	int n;

	if (bpf_get_func_ret(ctx, &ret))
		return 0;
	n = (int)ret;
	if (n <= 0)
		return 0;

	key_from_sock(&key, sk, proto);
	if (proto == PROTO_UDP && key.rport == 0)
		key_from_msg(&key, msg);

	lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	f = bpf_map_lookup_elem(&flows, &key);
	// The kernel recycles socket memory, so a closed entry with another local
	// port is a different connection that landed on the same address.
	if (!f || (f->closed && f->lport != lport)) {
		new_flow(&key, sk, sending ? n : 0, sending ? 0 : n);
		return 0;
	}
	__sync_fetch_and_add(sending ? &f->tx : &f->rx, n);
	f->last_ns = bpf_ktime_get_ns();
	f->lport = lport;
	return 0;
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(on_tcp_send, struct sock *sk, struct msghdr *msg)
{
	return account(ctx, sk, msg, PROTO_TCP, true);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(on_tcp_recv, struct sock *sk, struct msghdr *msg, __u64 len, int flags)
{
	if (flags & (MSG_PEEK | MSG_ERRQUEUE))
		return 0;
	return account(ctx, sk, msg, PROTO_TCP, false);
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(on_udp_send, struct sock *sk, struct msghdr *msg)
{
	// udpv6_sendmsg calls this for IPv4-mapped peers; its own hook counts them.
	if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET6)
		return 0;
	return account(ctx, sk, msg, PROTO_UDP, true);
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(on_udp_recv, struct sock *sk, struct msghdr *msg, __u64 len, int flags)
{
	if (flags & (MSG_PEEK | MSG_ERRQUEUE))
		return 0;
	return account(ctx, sk, msg, PROTO_UDP, false);
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(on_udp6_send, struct sock *sk, struct msghdr *msg)
{
	return account(ctx, sk, msg, PROTO_UDP, true);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(on_udp6_recv, struct sock *sk, struct msghdr *msg, __u64 len, int flags)
{
	if (flags & (MSG_PEEK | MSG_ERRQUEUE))
		return 0;
	return account(ctx, sk, msg, PROTO_UDP, false);
}

// Catches connects that never send data, and tells us when a flow is over.
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_state, struct sock *sk, int oldstate, int newstate)
{
	struct flow_key key = {};
	struct flow *f;

	if (newstate != TCP_SYN_SENT && newstate != TCP_CLOSE)
		return 0;
	if (BPF_CORE_READ(sk, sk_protocol) != PROTO_TCP)
		return 0;

	key_from_sock(&key, sk, PROTO_TCP);
	if (newstate == TCP_SYN_SENT) {
		// connect() runs in the caller's context, so the pid is right.
		new_flow(&key, sk, 0, 0);
		return 0;
	}
	f = bpf_map_lookup_elem(&flows, &key);
	if (f) {
		if (!f->lport)
			f->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
		f->closed = 1;
	}
	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
