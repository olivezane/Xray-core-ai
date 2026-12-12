package stat

import (
	"net"

	"github.com/xtls/xray-core/features/stats"
)

type Connection interface {
	net.Conn
}

type CounterConnection struct {
	Connection
	ReadCounter  stats.Counter
	WriteCounter stats.Counter
}

func (c *CounterConnection) Read(b []byte) (int, error) {
	nBytes, err := c.Connection.Read(b)
	if c.ReadCounter != nil {
		c.ReadCounter.Add(int64(nBytes))
	}

	return nBytes, err
}

func (c *CounterConnection) Write(b []byte) (int, error) {
	nBytes, err := c.Connection.Write(b)
	if c.WriteCounter != nil {
		c.WriteCounter.Add(int64(nBytes))
	}
	return nBytes, err
}

// Unwrapper is implemented by a wrapper that hides the connection it wraps, e.g.
// the connection tracker. Unwrapping keeps type checks (a *net.PacketConnWrapper,
// for instance) working through a wrapped connection.
type Unwrapper interface {
	Unwrap() net.Conn
}

// Transparent is implemented by a wrapper that only watches the connection it
// wraps, e.g. the connection tracker: every byte passes through it unchanged in
// both directions, and it buffers nothing. Code that must reach the raw
// connection, such as XTLS Vision switching to direct copy, reads and writes the
// wrapped connection in its place, so a wrapper that changes, buffers or
// reorders bytes must not implement it. Implementing Unwrapper alone does not
// make a wrapper transparent.
type Transparent interface {
	UnwrapTransparent() net.Conn
}

// TryUnwrapStatsConn returns the connection behind the wrappers Xray puts around
// a dialed or accepted connection, so that callers can see what it really is.
func TryUnwrapStatsConn(conn net.Conn) net.Conn {
	for conn != nil {
		switch wrapper := conn.(type) {
		case *CounterConnection:
			conn = wrapper.Connection
		case Unwrapper:
			conn = wrapper.Unwrap()
		default:
			return conn
		}
	}
	return conn
}
