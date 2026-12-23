// SPDX-License-Identifier: MPL-2.0
//
// The kernel side of the eBPF inbound. README.md describes the whole; in short:
//
//   capture_forward  tc ingress of a LAN interface     marks what the inbound takes, so that the ip rule of the
//                                                      inbound delivers it to this host
//   capture_local_*  tc egress of an outgoing          marks the same way, and moves the packet to the ingress
//                    interface                         of the loopback interface
//   steer            sk_lookup of the namespace        gives what was delivered that way to the sockets of Xray
//   track_*          tc, against the above             remembers the UDP flows that the other side began
//   own_socket       cgroup sock_create                tells the sockets of Xray apart, which are never captured
//
// No address is ever rewritten: both ends keep seeing the addresses they used.
//
// After a change, run "go generate ./proxy/ebpf" (needs clang and the headers of libbpf).

#include <stdbool.h>
#include <stddef.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/if_packet.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual MPL/GPL";

#define AF_INET 2
#define AF_INET6 10
#define LOOPBACK_IFINDEX 1

#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))

#define IP_MF 0x2000
#define IP_OFFSET 0x1fff
#define MAX_EXTENSION_HEADERS 6

#define SECOND 1000000000LL
#define UDP_FLOW_TIMEOUT (180 * SECOND)

// Set before the programs are loaded.
const volatile __u32 capture_mark = 0;
const volatile bool capture_tcp = false;
const volatile bool capture_udp = false;
// DNS is captured from excluded addresses as well.
const volatile bool capture_dns = false;

// The owner that sockets of Xray have in socket_owners.
volatile __u32 self_owner = 0;

struct address_key {
	__u32 prefix_len;
	struct in6_addr addr; // IPv4 as ::ffff:a.b.c.d
};

// The addresses of this host, kept up to date.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct address_key);
	__type(value, __u8);
} local_addresses SEC(".maps");

// What the config leaves out. It never changes.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1); // set to the number of prefixes
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct address_key);
	__type(value, __u8);
} excluded_addresses SEC(".maps");

// The sockets of Xray that take the traffic, see socket_index. The kernel removes a socket that is closed, so
// whatever happens to Xray, traffic is only captured while somebody is there to take it.
struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} listeners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} socket_owners SEC(".maps");

struct udp_flow_key {
	struct in6_addr near; // the app that is captured, or would be
	struct in6_addr far;
	__be16 near_port;
	__be16 far_port;
};

struct udp_flow {
	__u64 seen;
	__u64 captured;
};

// Who sent the first datagram decides about a UDP flow: what an app begins is captured, what comes in from
// elsewhere, to a server on this host or behind it, is not, nor are the answers to it.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct udp_flow_key);
	__type(value, struct udp_flow);
} udp_flows SEC(".maps");

struct fragment_key {
	struct in6_addr src;
	struct in6_addr dst;
	__u32 id;
};

// Datagrams whose first fragment was captured. The other fragments have no ports to decide by.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct fragment_key);
	__type(value, __u8);
} fragments SEC(".maps");

struct packet {
	struct in6_addr src;
	struct in6_addr dst;
	__be16 src_port;
	__be16 dst_port;
	__u32 fragment_id;
	__u8 protocol;
	bool ipv6;
	bool fragment;       // a part of a datagram
	bool later_fragment; // a part without the ports
	bool syn;            // the first segment of a connection
};

static __always_inline void map_ipv4(struct in6_addr *to, __be32 addr)
{
	to->s6_addr32[0] = 0;
	to->s6_addr32[1] = 0;
	to->s6_addr32[2] = bpf_htonl(0xffff);
	to->s6_addr32[3] = addr;
}

// parse reads the headers from the network header on, which works alike with and without a link layer header.
// It returns false for packets that are none of our business.
static __always_inline bool parse(struct __sk_buff *skb, struct packet *p)
{
	__u32 offset;

	__builtin_memset(p, 0, sizeof(*p));
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes_relative(skb, 0, &ip, sizeof(ip), BPF_HDR_START_NET))
			return false;
		if (ip.version != 4 || ip.ihl < 5)
			return false;
		map_ipv4(&p->src, ip.saddr);
		map_ipv4(&p->dst, ip.daddr);
		p->protocol = ip.protocol;
		p->fragment = ip.frag_off & bpf_htons(IP_MF | IP_OFFSET);
		p->later_fragment = ip.frag_off & bpf_htons(IP_OFFSET);
		p->fragment_id = ip.id;
		offset = ip.ihl * 4;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip;

		if (bpf_skb_load_bytes_relative(skb, 0, &ip, sizeof(ip), BPF_HDR_START_NET))
			return false;
		if (ip.version != 6)
			return false;
		__builtin_memcpy(&p->src, &ip.saddr, sizeof(p->src));
		__builtin_memcpy(&p->dst, &ip.daddr, sizeof(p->dst));
		p->ipv6 = true;
		p->protocol = ip.nexthdr;
		offset = sizeof(ip);

		for (int i = 0; i < MAX_EXTENSION_HEADERS; i++) {
			struct {
				__u8 next;
				__u8 len;
				__be16 frag_off;
				__be32 id;
			} ext;

			if (p->protocol != IPPROTO_HOPOPTS && p->protocol != IPPROTO_ROUTING &&
			    p->protocol != IPPROTO_DSTOPTS && p->protocol != IPPROTO_FRAGMENT)
				break;
			if (bpf_skb_load_bytes_relative(skb, offset, &ext, sizeof(ext), BPF_HDR_START_NET))
				return false;
			if (p->protocol == IPPROTO_FRAGMENT) {
				p->fragment = true;
				p->fragment_id = ext.id;
				p->later_fragment = ext.frag_off & bpf_htons(0xfff8);
				offset += 8;
			} else {
				offset += (ext.len + 1) * 8;
			}
			p->protocol = ext.next;
			if (p->later_fragment)
				break;
		}
	} else {
		return false;
	}

	if (p->later_fragment)
		return true;
	if (p->protocol == IPPROTO_TCP) {
		struct {
			__be16 src_port;
			__be16 dst_port;
			__u8 numbers[8];
			__u8 data_offset;
			__u8 flags;
		} tcp;

		if (bpf_skb_load_bytes_relative(skb, offset, &tcp, sizeof(tcp), BPF_HDR_START_NET))
			return false;
		p->src_port = tcp.src_port;
		p->dst_port = tcp.dst_port;
		p->syn = (tcp.flags & 0x12) == 0x02; // SYN without ACK
		return true;
	}
	if (p->protocol == IPPROTO_UDP) {
		__be16 ports[2];

		if (bpf_skb_load_bytes_relative(skb, offset, ports, sizeof(ports), BPF_HDR_START_NET))
			return false;
		p->src_port = ports[0];
		p->dst_port = ports[1];
		return true;
	}
	return false;
}

// elsewhere reports whether addr is a unicast address of another host.
static __always_inline bool elsewhere(const struct in6_addr *addr)
{
	struct address_key key = { .prefix_len = 128, .addr = *addr };

	if (addr->s6_addr32[0] == 0 && addr->s6_addr32[1] == 0 && addr->s6_addr32[2] == bpf_htonl(0xffff)) {
		__u8 first = addr->s6_addr[12];

		if (first == 0 || first == 127 || first >= 224)
			return false;
	} else {
		// multicast, link-local, and the block that has :: and ::1
		if (addr->s6_addr[0] == 0xff || (addr->s6_addr[0] == 0xfe && (addr->s6_addr[1] & 0xc0) == 0x80) ||
		    (addr->s6_addr32[0] == 0 && addr->s6_addr32[1] == 0))
			return false;
	}
	return !bpf_map_lookup_elem(&local_addresses, &key);
}

// wanted reports whether the config wants what is sent to this destination.
static __always_inline bool wanted(const struct packet *p)
{
	struct address_key key = { .prefix_len = 128, .addr = p->dst };

	if (!elsewhere(&p->dst))
		return false;
	if (capture_dns && p->dst_port == bpf_htons(53))
		return true;
	return !bpf_map_lookup_elem(&excluded_addresses, &key);
}

static __always_inline __u32 socket_index(bool udp, bool ipv6)
{
	return (udp ? 2 : 0) + (ipv6 ? 1 : 0);
}

static __always_inline bool listening(const struct packet *p)
{
	__u32 index = socket_index(p->protocol == IPPROTO_UDP, p->ipv6);
	struct bpf_sock *sk = bpf_map_lookup_elem(&listeners, &index);

	if (!sk)
		return false;
	bpf_sk_release(sk);
	return true;
}

// tcp_established reports whether this host has the far end of the connection, which it only has for connections
// that were captured. No table of connections is needed that way, and none that can overflow.
static __always_inline bool tcp_established(struct __sk_buff *skb, const struct packet *p)
{
	struct bpf_sock_tuple tuple = {};
	struct bpf_sock *sk;
	bool found;
	__u32 size;

	if (p->ipv6) {
		__builtin_memcpy(tuple.ipv6.saddr, &p->src, sizeof(tuple.ipv6.saddr));
		__builtin_memcpy(tuple.ipv6.daddr, &p->dst, sizeof(tuple.ipv6.daddr));
		tuple.ipv6.sport = p->src_port;
		tuple.ipv6.dport = p->dst_port;
		size = sizeof(tuple.ipv6);
	} else {
		tuple.ipv4.saddr = p->src.s6_addr32[3];
		tuple.ipv4.daddr = p->dst.s6_addr32[3];
		tuple.ipv4.sport = p->src_port;
		tuple.ipv4.dport = p->dst_port;
		size = sizeof(tuple.ipv4);
	}
	sk = bpf_skc_lookup_tcp(skb, &tuple, size, BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return false;
	// a server of this host that listens on the same port of every address is found too
	found = sk->state != BPF_TCP_LISTEN;
	bpf_sk_release(sk);
	return found;
}

static __always_inline bool udp_captured(const struct packet *p)
{
	struct udp_flow_key key = {
		.near = p->src,
		.far = p->dst,
		.near_port = p->src_port,
		.far_port = p->dst_port,
	};
	__u64 now = bpf_ktime_get_ns();
	struct udp_flow *flow = bpf_map_lookup_elem(&udp_flows, &key);

	// seen may be a little ahead of now, if another CPU wrote it
	if (flow && (__s64)(now - flow->seen) < UDP_FLOW_TIMEOUT) {
		if ((__s64)(now - flow->seen) > SECOND)
			flow->seen = now;
		return flow->captured && listening(p);
	}
	if (!wanted(p) || !listening(p))
		return false;

	struct udp_flow captured = { .seen = now, .captured = 1 };

	bpf_map_update_elem(&udp_flows, &key, &captured, BPF_ANY);
	return true;
}

// captured decides about a packet of an app. first is whether the packet may begin a flow.
static __always_inline bool captured(struct __sk_buff *skb, const struct packet *p, bool first)
{
	struct fragment_key fragment = {};
	__u8 one = 1;
	bool result;

	if (p->fragment) {
		fragment.src = p->src;
		fragment.dst = p->dst;
		fragment.id = p->fragment_id;
	}
	if (p->later_fragment)
		return bpf_map_lookup_elem(&fragments, &fragment);

	if (p->protocol == IPPROTO_TCP) {
		if (!capture_tcp)
			return false;
		if (p->syn)
			result = first && wanted(p) && listening(p);
		else
			result = tcp_established(skb, p);
	} else {
		if (!capture_udp)
			return false;
		result = first && udp_captured(p);
	}

	if (p->fragment) {
		if (result)
			bpf_map_update_elem(&fragments, &fragment, &one, BPF_ANY);
		else
			bpf_map_delete_elem(&fragments, &fragment);
	}
	return result;
}

static __always_inline bool own(struct bpf_sock *sk)
{
	__u32 *owner = bpf_sk_storage_get(&socket_owners, sk, NULL, 0);

	return owner && *owner == self_owner;
}

SEC("tc")
int capture_forward(struct __sk_buff *skb)
{
	struct packet p;

	// A tagged packet is for a VLAN interface on top of this one.
	if (skb->pkt_type != PACKET_HOST || skb->vlan_present)
		return TC_ACT_UNSPEC;
	if (!parse(skb, &p) || !captured(skb, &p, true))
		return TC_ACT_UNSPEC;
	skb->mark = capture_mark;
	return TC_ACT_OK;
}

static __always_inline int capture_local(struct __sk_buff *skb, bool has_link_header)
{
	struct ethhdr eth = {};
	struct bpf_sock *sk;
	struct packet p;
	bool first = false;

	if (skb->vlan_present || !parse(skb, &p))
		return TC_ACT_UNSPEC;

	// Only a socket of this host begins a flow here. A tunnel may leave the socket of what it carries on the
	// packets it sends, which that socket did not send, as its protocol or port tells. Packets that end a
	// connection may come without the socket.
	sk = skb->sk;
	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (sk) {
		if (own(sk))
			return TC_ACT_UNSPEC;
		first = sk->protocol == p.protocol &&
			(p.protocol != IPPROTO_UDP || sk->src_port == bpf_ntohs(p.src_port));
	}
	if (!captured(skb, &p, first))
		return TC_ACT_UNSPEC;

	// The loopback interface takes packets with a link layer header, addressed to 00:00:00:00:00:00.
	eth.h_proto = skb->protocol;
	if (!has_link_header && bpf_skb_change_head(skb, sizeof(eth), 0))
		return TC_ACT_SHOT;
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TC_ACT_SHOT;
	skb->mark = capture_mark;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

SEC("tc")
int capture_local_l2(struct __sk_buff *skb)
{
	return capture_local(skb, true);
}

SEC("tc")
int capture_local_l3(struct __sk_buff *skb)
{
	return capture_local(skb, false);
}

static __always_inline void track(struct __sk_buff *skb)
{
	struct packet p;

	if (skb->vlan_present || !capture_udp || !parse(skb, &p) || p.protocol != IPPROTO_UDP || p.later_fragment)
		return;

	struct udp_flow_key key = {
		.near = p.dst,
		.far = p.src,
		.near_port = p.dst_port,
		.far_port = p.src_port,
	};
	__u64 now = bpf_ktime_get_ns();
	struct udp_flow *flow = bpf_map_lookup_elem(&udp_flows, &key);

	if (flow && (__s64)(now - flow->seen) < UDP_FLOW_TIMEOUT) {
		if ((__s64)(now - flow->seen) > SECOND)
			flow->seen = now;
		return;
	}

	struct udp_flow direct = { .seen = now, .captured = 0 };

	bpf_map_update_elem(&udp_flows, &key, &direct, BPF_ANY);
}

// track_local is for the ingress of the interfaces that have capture_local.
SEC("tc")
int track_local(struct __sk_buff *skb)
{
	if (skb->pkt_type == PACKET_HOST)
		track(skb);
	return TC_ACT_UNSPEC;
}

// track_forward is for the egress of the interfaces that have capture_forward.
SEC("tc")
int track_forward(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	// what Xray sends there are answers to what was captured
	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (sk && own(sk))
		return TC_ACT_UNSPEC;
	track(skb);
	return TC_ACT_UNSPEC;
}

// steer looks at what is delivered to this host and matches no connected socket. The destination of a captured
// packet is the only one there that is not an address of this host.
SEC("sk_lookup")
int steer(struct bpf_sk_lookup *ctx)
{
	bool udp = ctx->protocol == IPPROTO_UDP;
	bool ipv6 = ctx->family == AF_INET6;
	struct bpf_sock *sk;
	struct in6_addr dst;
	__be32 ipv4;
	__u32 index;

	if (udp ? !capture_udp : !capture_tcp)
		return SK_PASS;
	// The verifier wants constant offsets into ctx. Reads in both branches of an if get merged into one with a
	// variable offset, so all is read, whichever version it is.
	dst.s6_addr32[0] = READ_ONCE(ctx->local_ip6[0]);
	dst.s6_addr32[1] = READ_ONCE(ctx->local_ip6[1]);
	dst.s6_addr32[2] = READ_ONCE(ctx->local_ip6[2]);
	dst.s6_addr32[3] = READ_ONCE(ctx->local_ip6[3]);
	ipv4 = READ_ONCE(ctx->local_ip4);
	if (!ipv6)
		map_ipv4(&dst, ipv4);
	if (!elsewhere(&dst))
		return SK_PASS;

	index = socket_index(udp, ipv6);
	sk = bpf_map_lookup_elem(&listeners, &index);
	if (!sk)
		return SK_PASS;
	bpf_sk_assign(ctx, sk, 0);
	bpf_sk_release(sk);
	return SK_PASS;
}

// own_socket records which sockets this process creates, by the ID the kernel knows it by. Xray may be in a PID
// namespace and not know that ID, so it creates a socket while self_owner is 0 and reads the ID off it.
SEC("cgroup/sock_create")
int own_socket(struct bpf_sock *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u32 self = self_owner;

	if (self == 0 || self == pid)
		bpf_sk_storage_get(&socket_owners, ctx, &pid, BPF_SK_STORAGE_GET_F_CREATE);
	return 1;
}
