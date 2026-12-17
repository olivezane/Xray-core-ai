package core

import (
	"bytes"
	"context"
	"io"
	"os"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal/done"
	xruntime "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
)

// StartInstance starts a new Xray instance with given serialized config.
// Supported formats include protobuf, JSON, TOML, and YAML.
//
// xray:api:stable
func StartInstance(configFormat string, configBytes []byte) (*Instance, error) {
	config, err := LoadConfig(configFormat, bytes.NewReader(configBytes))
	if err != nil {
		return nil, err
	}
	instance, err := New(config)
	if err != nil {
		return nil, err
	}
	if err := instance.Start(); err != nil {
		return nil, err
	}
	return instance, nil
}

// instanceContext returns ctx with the instance and its DialScope, so that
// what v dials for the caller uses v's DNS client and outbounds.
func instanceContext(ctx context.Context, v *Instance) context.Context {
	ctx = xruntime.ContextWithInstance(ctx, v)
	if v.Ctx != nil {
		if scope := internet.DialScopeFromContext(v.Ctx); scope != nil {
			ctx = internet.ContextWithDialScope(ctx, scope)
		}
	}
	return ctx
}

// Dial provides an easy way for upstream caller to create net.Conn through Xray.
// It dispatches the request to the given destination by the given Xray instance.
// Since it is under a proxy context, the LocalAddr() and RemoteAddr() in returned net.Conn
// will not show real addresses being used for communication.
//
// xray:api:stable
func Dial(ctx context.Context, v *Instance, dest net.Destination) (net.Conn, error) {
	ctx = instanceContext(ctx, v)

	dispatcher := v.Dispatcher
	if dispatcher == nil {
		return nil, errors.New("routing.Dispatcher is not registered in Xray core")
	}

	r, err := dispatcher.Dispatch(ctx, dest)
	if err != nil {
		return nil, err
	}
	var readerOpt cnc.ConnectionOption
	if dest.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(r.Reader)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(r.Reader)
	}
	return cnc.NewConnection(cnc.ConnectionInputMulti(r.Writer), readerOpt), nil
}

// DialUDP provides a way to exchange UDP packets through Xray instance to remote servers.
// Since it is under a proxy context, the LocalAddr() in returned PacketConn will not show the real address.
// A datagram can carry at most buf.Size bytes: WriteTo refuses a larger one rather than cut it.
// Deadlines apply as in net.PacketConn, with the exception that a write
// already handed to the dispatcher is not interrupted.
//
// xray:api:beta
func DialUDP(ctx context.Context, v *Instance) (net.PacketConn, error) {
	ctx = instanceContext(ctx, v)

	dispatcher := v.Dispatcher
	if dispatcher == nil {
		return nil, errors.New("routing.Dispatcher is not registered in Xray core")
	}
	return newUDPPacketConn(ctx, dispatcher), nil
}

type udpPacketConn struct {
	dispatcher    *routing.UDPDispatcher
	cache         chan *udp.Packet
	done          *done.Instance
	ctx           context.Context
	stop          func() bool
	readDeadline  *deadline
	writeDeadline *deadline
}

func newUDPPacketConn(ctx context.Context, dispatcher routing.Dispatcher) net.PacketConn {
	c := &udpPacketConn{
		cache:         make(chan *udp.Packet, 16),
		done:          done.New(),
		ctx:           ctx,
		readDeadline:  newDeadline(),
		writeDeadline: newDeadline(),
	}
	c.dispatcher = routing.NewUDPDispatcher(dispatcher, c.callback)
	c.stop = context.AfterFunc(ctx, func() { _ = c.Close() })
	return c
}

func (c *udpPacketConn) callback(_ context.Context, packet *udp.Packet) {
	select {
	case <-c.done.Wait():
		packet.Payload.Release()
	case c.cache <- packet:
	default:
		packet.Payload.Release()
	}
}

func (c *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	expired := c.readDeadline.wait()
	if isClosed(expired) {
		return 0, nil, os.ErrDeadlineExceeded
	}
	var packet *udp.Packet
	select {
	case <-c.done.Wait():
		select {
		case packet = <-c.cache:
		default:
			return 0, nil, io.EOF
		}
	case packet = <-c.cache:
	case <-expired:
		return 0, nil, os.ErrDeadlineExceeded
	}
	defer packet.Payload.Release()
	return copy(p, packet.Payload.Bytes()), &net.UDPAddr{
		IP:   packet.Source.Address.IP(),
		Port: int(packet.Source.Port),
	}, nil
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.done.Done() {
		return 0, io.ErrClosedPipe
	}
	if isClosed(c.writeDeadline.wait()) {
		return 0, os.ErrDeadlineExceeded
	}
	// A datagram is sent whole or not at all.
	if len(p) > buf.Size {
		return 0, errors.New("UDP datagram of ", len(p), " bytes exceeds the limit of ", buf.Size)
	}
	buffer := buf.New()
	n := copy(buffer.Extend(int32(len(p))), p)

	destination := net.DestinationFromAddr(addr)
	buffer.UDP = &destination
	if err := c.dispatcher.Dispatch(c.ctx, destination, buffer); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *udpPacketConn) Close() error {
	c.stop()
	err := c.done.Close()
	// Stop pending deadline timers.
	c.readDeadline.set(time.Time{})
	c.writeDeadline.set(time.Time{})
	_ = c.dispatcher.Close()
	for {
		select {
		case packet := <-c.cache:
			packet.Payload.Release()
		default:
			return err
		}
	}
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	return nil
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.set(t)
	return nil
}
