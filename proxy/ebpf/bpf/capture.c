// SPDX-License-Identifier: MPL-2.0
//
// The kernel side of the eBPF inbound. README.md describes the whole; in short:
//
//   capture_forward  tc ingress of a LAN interface     marks what the inbound takes, so that the ip rule of the
//                                                      inbound delivers it to this host
//   capture_local_*  tc egress of an outgoing          marks the same way, and moves the packet to the ingress
//                    interface                         of the loopback interface, or back to that of its own
//   mark_moved       tc ingress of the loopback        sets the mark once more, kernels before 5.10 or so lose it when a
//                    interface                         packet is moved
//   steer            sk_lookup of the namespace        gives what was delivered that way to the sockets of Xray
//   track_*          tc, against the above             remembers the UDP flows that the other side began
//   own_socket       cgroup sock_create                remembers which process made a socket: those of Xray are never
//                                                      captured, and routing rules ask for the others
//
// No address is ever rewritten: both ends keep seeing the addresses they used.
//
// This is compiled twice. Without LEGACY it is for Linux 5.9, and for 5.2 without steer, own_socket and capture_local_l3,
// which the inbound can do without. With LEGACY it is for 4.14, which has no way to
//
//   ask a packet for its socket, but only for the cookie of that          own_cookies in place of socket_owners
//   ask for the socket of a connection                                    a table of connections, tcp_flows
//   read from the network header on                                       a program each for interfaces with and
//                                                                         without a link layer header, _l2 and _l3,
//                                                                         where the other build does with one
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

// What tc_index has for a packet that was moved to the ingress of an interface. Its mark may be lost, this is not.
#define MOVED 0x0b1f

struct settings {
	__u64 started; // when the inbound did, as bpf_ktime_get_ns has it
	__u32 mark;  // of captured packets
	__u32 owner; // the process that is Xray, as in socket_owners
	bool tcp;    // what is captured
	bool udp;
	bool ipv6;
	bool dns;          // whatever else its destination, port or app would mean
	bool users;        // whether there is anything in the map of that name
	bool only_users;   // whether an app is left alone that is not in it
	bool sources;
	bool only_sources;
	bool ports;        // whether there is anything in excluded_ports
	__u8 udp_mask;     // the number of UDP sockets per IP version less one, which is a power of two
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct settings);
} settings SEC(".maps");

static __always_inline const struct settings *get_settings(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&settings, &zero);
}

struct address_key {
	__u32 prefix_len;
	struct in6_addr addr; // IPv4 as ::ffff:a.b.c.d
};

// The addresses of this host, kept up to date. The value is 0 for one that is not anymore, if the kernel cannot remove it.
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

// The ports that the config leaves out, a bit for each.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} excluded_ports SEC(".maps");

// What the config says about an app or another host. These are the values of the maps that follow.
enum choice {
	NONE,
	INCLUDED,
	EXCLUDED,
};

struct user_key {
	__u32 prefix_len;
	__be32 uid;
};

// The users whose apps are chosen. It changes as apps are installed on Android.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct user_key);
	__type(value, __u8);
} users SEC(".maps");

// The hosts whose traffic is chosen of what is forwarded, by address and by hardware address.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1); // set to the number of prefixes
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct address_key);
	__type(value, __u8);
} sources SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1); // set to the number of addresses
	__type(key, __u8[ETH_ALEN]);
	__type(value, __u8);
} source_macs SEC(".maps");

struct origin_key {
	struct in6_addr addr;
	__be16 port;
	__u8 protocol;
	__u8 zero;
};

struct origin {
	struct in6_addr far;
	__be16 far_port;
	__u16 zero;
	__u32 uid;
	__u32 pid; // 0 if not known
};

// Which app began the last captured flow from an address and port.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct origin_key);
	__type(value, struct origin);
} origins SEC(".maps");

#ifndef LEGACY
#define MAX_UDP_SOCKETS 16

// The sockets of Xray that take the traffic, see socket_index.
struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__uint(max_entries, 2 + 2 * MAX_UDP_SOCKETS);
	__type(key, __u32);
	__type(value, __u64);
} listeners SEC(".maps");

// The process that made a socket, as the kernel numbers it.
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} socket_owners SEC(".maps");
#else
// The cookies of the sockets of Xray. Those of closed sockets go when there are too many.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u8);
} own_cookies SEC(".maps");
#endif

struct flow_key {
	struct in6_addr near; // the app that is captured, or would be
	struct in6_addr far;
	__be16 near_port;
	__be16 far_port;
};

struct udp_flow {
	__u64 seen;
	__u64 captured;
	__u64 cookie; // of the socket on this host that it is about, 0 if it is about any or another host
};

// Who sent the first datagram decides about a UDP flow: what an app begins is captured, what comes in from
// elsewhere, to a server on this host or behind it, is not, nor are the answers to it. See do_track for flows from before
// the inbound started.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct udp_flow);
} udp_flows SEC(".maps");

#ifdef LEGACY
// The connections that were captured. Those that are idle for longest go when there are too many.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, __u8);
} tcp_flows SEC(".maps");
#endif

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

// load reads from the network header on, before which there may be a link layer header.
static __always_inline bool load(struct __sk_buff *skb, bool has_link_header, __u32 offset, void *to, __u32 size)
{
#ifndef LEGACY
	return !bpf_skb_load_bytes_relative(skb, offset, to, size, BPF_HDR_START_NET);
#else
	return !bpf_skb_load_bytes(skb, offset + (has_link_header ? ETH_HLEN : 0), to, size);
#endif
}

// parse returns false for packets that are none of our business.
static __always_inline bool parse(struct __sk_buff *skb, bool has_link_header, struct packet *p)
{
	__u32 offset;

	__builtin_memset(p, 0, sizeof(*p));
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (!load(skb, has_link_header, 0, &ip, sizeof(ip)))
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

		if (!load(skb, has_link_header, 0, &ip, sizeof(ip)))
			return false;
		if (ip.version != 6)
			return false;
		__builtin_memcpy(&p->src, &ip.saddr, sizeof(p->src));
		__builtin_memcpy(&p->dst, &ip.daddr, sizeof(p->dst));
		p->ipv6 = true;
		p->protocol = ip.nexthdr;
		offset = sizeof(ip);

#pragma unroll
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
			if (!load(skb, has_link_header, offset, &ext, sizeof(ext)))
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

		if (!load(skb, has_link_header, offset, &tcp, sizeof(tcp)))
			return false;
		p->src_port = tcp.src_port;
		p->dst_port = tcp.dst_port;
		p->syn = (tcp.flags & 0x12) == 0x02; // SYN without ACK
		return true;
	}
	if (p->protocol == IPPROTO_UDP) {
		__be16 ports[2];

		if (!load(skb, has_link_header, offset, ports, sizeof(ports)))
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
	__u8 *local;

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
	local = bpf_map_lookup_elem(&local_addresses, &key);
	return !local || !*local;
}

// side is where a packet comes from.
enum side {
	LOCAL,      // an app on this host
	FORWARD_L2, // another host, and it has a link layer header
	FORWARD_L3, // another host, and it has none
};

static __always_inline __u8 user_choice(struct __sk_buff *skb)
{
	struct user_key key = { .prefix_len = 32, .uid = bpf_htonl(bpf_get_socket_uid(skb)) };
	__u8 *choice = bpf_map_lookup_elem(&users, &key);

	return choice ? *choice : NONE;
}

static __always_inline __u8 source_choice(struct __sk_buff *skb, const struct packet *p, enum side side)
{
	struct address_key key = { .prefix_len = 128, .addr = p->src };
	__u8 *by_addr = bpf_map_lookup_elem(&sources, &key);
	__u8 result = by_addr ? *by_addr : NONE;
	__u8 mac[ETH_ALEN];

	if (result == EXCLUDED || side != FORWARD_L2)
		return result;
	if (!bpf_skb_load_bytes(skb, offsetof(struct ethhdr, h_source), mac, sizeof(mac))) {
		__u8 *by_mac = bpf_map_lookup_elem(&source_macs, mac);

		if (by_mac)
			return *by_mac;
	}
	return result;
}

static __always_inline bool port_excluded(__be16 port)
{
	__u32 number = bpf_ntohs(port);
	__u32 index = number >> 6;
	__u64 *bits = bpf_map_lookup_elem(&excluded_ports, &index);

	return bits && (*bits >> (number & 63)) & 1;
}

// wanted reports whether the config wants a flow that begins with this packet.
static __always_inline bool wanted(struct __sk_buff *skb, const struct settings *s, const struct packet *p, enum side side)
{
	struct address_key key = { .prefix_len = 128, .addr = p->dst };
	bool dns = s->dns && p->dst_port == bpf_htons(53);

	if (!elsewhere(&p->dst))
		return false;
	if (side == LOCAL && s->users) {
		__u8 choice = user_choice(skb);

		// DNS may be sent by a resolver on behalf of the apps that are chosen
		if (choice == EXCLUDED || (choice == NONE && s->only_users && !dns))
			return false;
	}
	if (side != LOCAL && s->sources) {
		__u8 choice = source_choice(skb, p, side);

		if (choice == EXCLUDED || (choice == NONE && s->only_sources))
			return false;
	}
	if (dns)
		return true;
	if (s->ports && port_excluded(p->dst_port))
		return false;
	return !bpf_map_lookup_elem(&excluded_addresses, &key);
}

// begins remembers which app began a flow that is captured.
static __always_inline void begins(struct __sk_buff *skb, const struct packet *p, enum side side)
{
	struct origin_key key = { .addr = p->src, .port = p->src_port, .protocol = p->protocol };
	struct origin origin = { .far = p->dst, .far_port = p->dst_port };

	if (side != LOCAL)
		return;
	origin.uid = bpf_get_socket_uid(skb);
#ifndef LEGACY
	struct bpf_sock *sk = skb->sk;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (sk) {
		__u32 *pid = bpf_sk_storage_get(&socket_owners, sk, NULL, 0);

		if (pid)
			origin.pid = *pid;
	}
#endif
	bpf_map_update_elem(&origins, &key, &origin, BPF_ANY);
}

// sent_flow is the flow of a packet that the near side sent.
static __always_inline struct flow_key sent_flow(const struct packet *p)
{
	struct flow_key key = {
		.near = p->src,
		.far = p->dst,
		.near_port = p->src_port,
		.far_port = p->dst_port,
	};

	return key;
}

#ifndef LEGACY
// tcp_captured reports whether this host has the far end of the connection though that is not one of its addresses,
// which only goes for connections that were captured. No table of connections is needed that way, and none that can overflow.
static __always_inline bool tcp_captured(struct __sk_buff *skb, const struct packet *p)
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
	// and so is the connection of anybody to a server of this host, or of this host to another
	return found && elsewhere(&p->dst);
}

static __always_inline void tcp_begins(const struct packet *p, bool captured)
{
}
#else
static __always_inline bool tcp_captured(struct __sk_buff *skb, const struct packet *p)
{
	struct flow_key key = sent_flow(p);

	return bpf_map_lookup_elem(&tcp_flows, &key);
}

static __always_inline void tcp_begins(const struct packet *p, bool captured)
{
	struct flow_key key = sent_flow(p);
	__u8 one = 1;

	if (captured)
		bpf_map_update_elem(&tcp_flows, &key, &one, BPF_ANY);
	else
		bpf_map_delete_elem(&tcp_flows, &key);
}
#endif

static __always_inline bool udp_captured(struct __sk_buff *skb, const struct settings *s, const struct packet *p, enum side side)
{
	struct flow_key key = sent_flow(p);
	__u64 now = bpf_ktime_get_ns();
	__u64 cookie = side == LOCAL ? bpf_get_socket_cookie(skb) : 0;
	struct udp_flow *flow = bpf_map_lookup_elem(&udp_flows, &key);

	// Another app may get the port soon after, which is another flow then, unless the other side began this one.
	// seen may be a little ahead of now, if another CPU wrote it.
	if (flow && (__s64)(now - flow->seen) < UDP_FLOW_TIMEOUT &&
	    (flow->cookie == cookie || (!flow->captured && !flow->cookie))) {
		if ((__s64)(now - flow->seen) > SECOND)
			flow->seen = now;
		return flow->captured;
	}
	if (!wanted(skb, s, p, side))
		return false;

	struct udp_flow captured = { .seen = now, .captured = 1, .cookie = cookie };

	bpf_map_update_elem(&udp_flows, &key, &captured, BPF_ANY);
	begins(skb, p, side);
	return true;
}

// captured decides about a packet of an app. first is whether the packet may begin a flow.
static __always_inline bool captured(struct __sk_buff *skb, const struct settings *s, const struct packet *p, enum side side,
				     bool first)
{
	struct fragment_key fragment = {};
	__u8 one = 1;
	bool result;

	if (p->ipv6 && !s->ipv6)
		return false;
	if (p->fragment) {
		fragment.src = p->src;
		fragment.dst = p->dst;
		fragment.id = p->fragment_id;
	}
	if (p->later_fragment)
		return bpf_map_lookup_elem(&fragments, &fragment);

	if (p->protocol == IPPROTO_TCP) {
		if (!s->tcp)
			return false;
		if (p->syn) {
			result = first && wanted(skb, s, p, side);
			tcp_begins(p, result);
			if (result)
				begins(skb, p, side);
		} else {
			result = tcp_captured(skb, p);
		}
	} else {
		if (!s->udp)
			return false;
		result = first && udp_captured(skb, s, p, side);
	}

	if (p->fragment) {
		if (result)
			bpf_map_update_elem(&fragments, &fragment, &one, BPF_ANY);
		else
			bpf_map_delete_elem(&fragments, &fragment);
	}
	return result;
}

enum sender {
	UNKNOWN, // no socket of this host sent the packet, or it is not known which
	APP,
	XRAY,
};

// sender_of tells who sent a packet that leaves. p is NULL if only XRAY matters.
static __always_inline enum sender sender_of(struct __sk_buff *skb, const struct settings *s, const struct packet *p)
{
#ifndef LEGACY
	struct bpf_sock *sk = skb->sk;
	__u32 *owner;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (!sk)
		return UNKNOWN;
	owner = bpf_sk_storage_get(&socket_owners, sk, NULL, 0);
	if (owner && *owner == s->owner)
		return XRAY;
	// A tunnel may leave the socket of what it carries on the packets it sends, which that socket did not send, as
	// its protocol or port tells.
	if (p && (sk->protocol != p->protocol || (p->protocol == IPPROTO_UDP && sk->src_port != bpf_ntohs(p->src_port))))
		return UNKNOWN;
	return APP;
#else
	__u64 cookie = bpf_get_socket_cookie(skb);

	if (!cookie)
		return UNKNOWN;
	return bpf_map_lookup_elem(&own_cookies, &cookie) ? XRAY : APP;
#endif
}

static __always_inline int do_capture_forward(struct __sk_buff *skb, bool has_link_header)
{
	const struct settings *s = get_settings();
	struct packet p;

	// A tagged packet is for a VLAN interface on top of this one.
	if (!s || skb->pkt_type != PACKET_HOST || skb->vlan_present)
		return TC_ACT_UNSPEC;
	if (!parse(skb, has_link_header, &p) || !captured(skb, s, &p, has_link_header ? FORWARD_L2 : FORWARD_L3, true))
		return TC_ACT_UNSPEC;
	skb->mark = s->mark;
	return TC_ACT_OK;
}

enum link {
	L2,      // the packets have a link layer header
	L3,      // they have none
	L3_BACK, // they have none, and the kernel has no way to add one
};

static __always_inline int do_capture_local(struct __sk_buff *skb, enum link link)
{
	const struct settings *s = get_settings();
	struct ethhdr eth = {};
	enum sender sender;
	struct packet p;

	if (!s || skb->vlan_present || !parse(skb, link == L2, &p))
		return TC_ACT_UNSPEC;
	// Only a socket of this host begins a flow here. Packets that end a connection may come without the socket.
	sender = sender_of(skb, s, &p);
	if (sender == XRAY || !captured(skb, s, &p, LOCAL, sender == APP))
		return TC_ACT_UNSPEC;

	skb->mark = s->mark;
	skb->tc_index = MOVED;
	if (link == L3_BACK)
		return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
	// The loopback interface takes packets with a link layer header, addressed to 00:00:00:00:00:00.
	eth.h_proto = skb->protocol;
#ifndef LEGACY
	if (link == L3 && bpf_skb_change_head(skb, sizeof(eth), 0))
		return TC_ACT_SHOT;
#endif
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TC_ACT_SHOT;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

static __always_inline int do_track(struct __sk_buff *skb, const struct settings *s, bool has_link_header)
{
	struct packet p;

	if (skb->vlan_present || !s->udp || !parse(skb, has_link_header, &p) || p.protocol != IPPROTO_UDP || p.later_fragment)
		return TC_ACT_UNSPEC;

	struct flow_key key = {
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
		// What is captured gets its answers from Xray. If the other side sends any past it, it knows the app from
		// before the inbound started, when nobody saw who began the flow: that socket is left alone from here on.
		// Later that would let the other side undo the capture.
		if (flow->captured && (__s64)(now - s->started) < UDP_FLOW_TIMEOUT)
			flow->captured = 0;
		return TC_ACT_UNSPEC;
	}

	struct udp_flow direct = { .seen = now, .captured = 0 };

	bpf_map_update_elem(&udp_flows, &key, &direct, BPF_ANY);
	return TC_ACT_UNSPEC;
}

// moved reports whether capture_local moved the packet here, and sees to it that it has the mark.
static __always_inline bool moved(struct __sk_buff *skb)
{
	const struct settings *s;

	if (skb->tc_index != MOVED)
		return false;
	s = get_settings();
	if (!s)
		return false;
	skb->tc_index = 0;
	skb->mark = s->mark;
	return true;
}

// do_track_local is for the ingress of the interfaces that have capture_local.
static __always_inline int do_track_local(struct __sk_buff *skb, bool has_link_header)
{
	const struct settings *s = get_settings();

	if (!s || moved(skb) || skb->pkt_type != PACKET_HOST)
		return TC_ACT_UNSPEC;
	return do_track(skb, s, has_link_header);
}

// do_track_forward is for the egress of the interfaces that have capture_forward.
static __always_inline int do_track_forward(struct __sk_buff *skb, bool has_link_header)
{
	const struct settings *s = get_settings();

	// what Xray sends there are answers to what was captured
	if (!s || sender_of(skb, s, NULL) == XRAY)
		return TC_ACT_UNSPEC;
	return do_track(skb, s, has_link_header);
}

#define PROGRAMS(name)                                                                                                 \
	SEC("tc") int name##_l2(struct __sk_buff *skb) { return do_##name(skb, true); }                                \
	SEC("tc") int name##_l3(struct __sk_buff *skb) { return do_##name(skb, false); }
#ifndef LEGACY
#define PROGRAM(name)                                                                                                  \
	SEC("tc") int name(struct __sk_buff *skb) { return do_##name(skb, false); }
#else
#define PROGRAM(name) PROGRAMS(name)
#endif

PROGRAMS(capture_forward)
PROGRAM(track_local)
PROGRAM(track_forward)

SEC("tc") int capture_local_l2(struct __sk_buff *skb) { return do_capture_local(skb, L2); }
#ifndef LEGACY
SEC("tc") int capture_local_l3(struct __sk_buff *skb) { return do_capture_local(skb, L3); }
#endif
SEC("tc") int capture_local_l3_back(struct __sk_buff *skb) { return do_capture_local(skb, L3_BACK); }

// mark_moved is for the ingress of the loopback interface.
SEC("tc") int mark_moved(struct __sk_buff *skb)
{
	moved(skb);
	return TC_ACT_UNSPEC;
}

#ifndef LEGACY
// socket_index is where in listeners the socket is: one for TCP over IPv4 and one over IPv6, then such pairs for UDP.
static __always_inline __u32 socket_index(bool udp, bool ipv6, __u32 number)
{
	return (udp ? 2 + 2 * number : 0) + (ipv6 ? 1 : 0);
}

// steer looks at what is delivered to this host and matches no connected socket. The destination of a captured
// packet is the only one there that is not an address of this host.
SEC("sk_lookup")
int steer(struct bpf_sk_lookup *ctx)
{
	bool udp = ctx->protocol == IPPROTO_UDP;
	bool ipv6 = ctx->family == AF_INET6;
	const struct settings *s = get_settings();
	struct bpf_sock *sk;
	struct in6_addr dst;
	__be32 ipv4;
	__u32 index, hash;

	if (!s || (udp ? !s->udp : !s->tcp))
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

	// What comes from one address and port has to get to one socket, which has the session.
	hash = READ_ONCE(ctx->remote_ip4) ^ READ_ONCE(ctx->remote_ip6[0]) ^ READ_ONCE(ctx->remote_ip6[1]);
	hash ^= READ_ONCE(ctx->remote_ip6[2]) ^ READ_ONCE(ctx->remote_ip6[3]) ^ READ_ONCE(ctx->remote_port);
	hash = (hash * 0x9e3779b1) >> 24;
	index = socket_index(udp, ipv6, hash & s->udp_mask);
	sk = bpf_map_lookup_elem(&listeners, &index);
	if (!sk)
		return SK_PASS;
	bpf_sk_assign(ctx, sk, 0);
	bpf_sk_release(sk);
	return SK_PASS;
}

// own_socket records which process creates a socket, by the ID the kernel knows it by. Xray may be in a PID namespace and
// not know that ID of its own, so it creates a socket and reads the ID off it.
SEC("cgroup/sock_create")
int own_socket(struct bpf_sock *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;

	bpf_sk_storage_get(&socket_owners, ctx, &pid, BPF_SK_STORAGE_GET_F_CREATE);
	return 1;
}
#endif
