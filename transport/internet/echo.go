package internet

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	gonet "net"
	"net/netip"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// EchoConn sends ICMP echo requests to one address and reads the replies to them.
type EchoConn struct {
	conn gonet.PacketConn
	to   gonet.Addr
	addr netip.Addr
	// id is the identifier of the requests, by which their replies are told from those to others
	id uint16
}

const (
	echoRequestV4, echoReplyV4 = 8, 0
	echoRequestV6, echoReplyV6 = 128, 129
	echoHeaderSize             = 8
)

// DialEcho opens a socket for echo requests to destination that leaves the way the system dialer's do: the dialer
// controllers apply to it, and of sockopt the mark and the interface. The source may be the zero Addr. A custom system
// dialer has a way of its own that is not known here, so there is an error with one.
func DialEcho(ctx context.Context, source, destination netip.Addr, sockopt *SocketConfig) (*EchoConn, error) {
	if _, ok := effectiveSystemDialer.(*DefaultSystemDialer); !ok {
		return nil, errors.New("a custom system dialer sends no echo requests")
	}
	destination = destination.Unmap()
	if !source.IsValid() {
		source = netip.IPv6Unspecified()
		if destination.Is4() {
			source = netip.IPv4Unspecified()
		}
	}
	if source = source.Unmap(); source.Is4() != destination.Is4() {
		return nil, errors.New("no echo request from ", source, " to ", destination)
	}
	controllers := DialerControllers()
	control := func(c syscall.RawConn) error {
		network, sockoptNetwork := "ip6", "udp6"
		if destination.Is4() {
			network, sockoptNetwork = "ip4", "udp4"
		}
		address := netip.AddrPortFrom(destination, 0).String()
		for _, ctl := range controllers {
			if err := ctl(network, address, c); err != nil {
				return errors.New("failed to apply external controller").Base(err)
			}
		}
		if sockopt == nil || sockopt.Mark == 0 && sockopt.Interface == "" {
			return nil
		}
		// the others are for TCP and UDP
		way := &SocketConfig{Mark: sockopt.Mark, Interface: sockopt.Interface}
		var sockErr error
		if err := c.Control(func(fd uintptr) { sockErr = applyOutboundSocketOptions(sockoptNetwork, address, fd, way) }); err != nil {
			return err
		}
		return sockErr
	}

	c := &EchoConn{addr: destination, id: uint16(rand.Uint32())}
	var err error
	if c.conn, err = listenEcho(source, control, &c.id); err == nil {
		c.to = &gonet.UDPAddr{IP: destination.AsSlice(), Zone: destination.Zone()}
		return c, nil
	}
	errors.LogDebugInner(ctx, err, "no socket for echo requests without privileges")
	network := "ip6:58"
	if destination.Is4() {
		network = "ip4:1"
	}
	lc := gonet.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error { return control(raw) }}
	if c.conn, err = lc.ListenPacket(ctx, network, source.String()); err != nil {
		return nil, errors.New("failed to open a socket for echo requests").Base(err)
	}
	c.to = &gonet.IPAddr{IP: destination.AsSlice(), Zone: destination.Zone()}
	return c, nil
}

// Write sends message, an echo request with its ICMP header, whose identifier and checksum are replaced.
func (c *EchoConn) Write(message []byte) error {
	if len(message) < echoHeaderSize {
		return errors.New("an echo request of ", len(message), " bytes")
	}
	message[0], message[1], message[2], message[3] = echoRequestV6, 0, 0, 0
	binary.BigEndian.PutUint16(message[4:], c.id)
	if c.addr.Is4() {
		message[0] = echoRequestV4
		// the system fills in that of IPv6, which covers the addresses
		binary.BigEndian.PutUint16(message[2:], echoChecksum(message))
	}
	_, err := c.conn.WriteTo(message, c.to)
	return err
}

// Read waits for the reply to one of the requests, reads it into b and returns it with its ICMP header, in which the
// identifier and the checksum are not those of the request that was given to Write.
func (c *EchoConn) Read(b []byte) ([]byte, error) {
	for {
		n, from, err := c.conn.ReadFrom(b)
		if err != nil {
			return nil, err
		}
		m := b[:n]
		reply := byte(echoReplyV6)
		if c.addr.Is4() {
			reply = echoReplyV4
			// some systems leave the IP header in front, where no type of ICMP message is taken for one
			if len(m) >= 20 && m[0]>>4 == 4 {
				m = m[min(int(m[0]&0xf)*4, len(m)):]
			}
		}
		if len(m) < echoHeaderSize || m[0] != reply || m[1] != 0 || binary.BigEndian.Uint16(m[4:]) != c.id {
			continue
		}
		var ip gonet.IP
		switch from := from.(type) {
		case *gonet.UDPAddr:
			ip = from.IP
		case *gonet.IPAddr:
			ip = from.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap() == c.addr.WithZone("") {
			return m, nil
		}
	}
}

// SetReadDeadline sets when Read gives up.
func (c *EchoConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *EchoConn) Close() error {
	return c.conn.Close()
}

func echoChecksum(b []byte) uint16 {
	var s uint32
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}
