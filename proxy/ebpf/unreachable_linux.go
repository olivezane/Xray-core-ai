package ebpf

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// unreachable tells apps that nobody takes what they sent by UDP, as a host does whose port is closed. A browser whose QUIC
// is blocked goes on with TCP at once then, instead of waiting for an answer.
type unreachable struct {
	ctx          context.Context
	conn4, conn6 *net.IPConn // nil if there is none
}

// newUnreachable opens the sockets, which takes CAP_NET_RAW. The inbound does without them if it has to.
func newUnreachable(ctx context.Context, ipv6 bool) *unreachable {
	u := &unreachable{ctx: ctx}
	open := func(network, address string) *net.IPConn {
		// The kernel takes packets with their IP header for this protocol, from any address, and never delivers one.
		conn, err := (&net.ListenConfig{}).ListenPacket(ctx, network+":255", address)
		if err != nil {
			errors.LogInfoInner(ctx, err, "[ebpf] apps are not told when their UDP is blocked, which takes CAP_NET_RAW")
			return nil
		}
		return conn.(*net.IPConn)
	}
	u.conn4 = open("ip4", "0.0.0.0")
	if ipv6 {
		u.conn6 = open("ip6", "::")
	}
	return u
}

// report tells app that nothing takes what it sent to far.
func (u *unreachable) report(app, far netip.AddrPort) {
	conn := u.conn4
	if app.Addr().Is6() {
		conn = u.conn6
	}
	if conn == nil || app.Addr().Is4() != far.Addr().Is4() {
		return
	}
	if _, err := conn.WriteToIP(unreachableMessage(app, far), &net.IPAddr{IP: app.Addr().AsSlice()}); err != nil {
		errors.LogDebugInner(u.ctx, err, "[ebpf] failed to tell ", app, " that ", far, " does not answer")
	}
}

func (u *unreachable) Close() error {
	var errs []error
	for _, conn := range []*net.IPConn{u.conn4, u.conn6} {
		if conn != nil {
			errs = append(errs, conn.Close())
		}
	}
	return errors.Combine(errs...)
}

// unreachableMessage returns the packet in which far says that its port is closed: "port unreachable" of ICMP, and the
// headers of what app sent.
func unreachableMessage(app, far netip.AddrPort) []byte {
	const icmpSize, udpSize = 8, 8
	kind, code, protocol := byte(3), byte(3), byte(unix.IPPROTO_ICMP)
	if app.Addr().Is6() {
		kind, code, protocol = 1, 4, unix.IPPROTO_ICMPV6
	}
	about := appendIPHeader(nil, app.Addr(), far.Addr(), unix.IPPROTO_UDP, udpSize)
	about = binary.BigEndian.AppendUint16(about, app.Port())
	about = binary.BigEndian.AppendUint16(about, far.Port())
	about = binary.BigEndian.AppendUint16(about, udpSize)
	about = append(about, 0, 0) // no checksum

	size := icmpSize + len(about)
	packet := appendIPHeader(nil, far.Addr(), app.Addr(), protocol, size)
	start := len(packet)
	packet = append(packet, kind, code, 0, 0, 0, 0, 0, 0)
	packet = append(packet, about...)
	var sum uint32
	if app.Addr().Is6() {
		// that of IPv6 covers the addresses, the size and the protocol
		sum = addWords(addWords(0, far.Addr().AsSlice()), app.Addr().AsSlice()) + uint32(size) + uint32(protocol)
	}
	binary.BigEndian.PutUint16(packet[start+2:], checksum(sum, packet[start:]))
	return packet
}

func appendIPHeader(b []byte, src, dst netip.Addr, protocol byte, payload int) []byte {
	const ttl = 64
	start := len(b)
	if src.Is4() {
		b = append(b, 0x45, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(20+payload))
		b = append(b, 0, 0, 0, 0, ttl, protocol, 0, 0)
	} else {
		b = append(b, 0x60, 0, 0, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(payload))
		b = append(b, protocol, ttl)
	}
	b = append(b, src.AsSlice()...)
	b = append(b, dst.AsSlice()...)
	if src.Is4() {
		binary.BigEndian.PutUint16(b[start+10:], checksum(0, b[start:]))
	}
	return b
}

// addWords adds the 16-bit words of b, whose length is even.
func addWords(sum uint32, b []byte) uint32 {
	for ; len(b) > 0; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	return sum
}

func checksum(sum uint32, b []byte) uint16 {
	sum = addWords(sum, b)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
