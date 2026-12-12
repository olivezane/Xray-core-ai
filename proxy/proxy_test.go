package proxy

import (
	"bytes"
	"context"
	gonet "net"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func tlsRecord(n int) []byte {
	b := make([]byte, 5+n)
	b[0], b[1], b[2] = 0x17, 0x03, 0x03
	b[3], b[4] = byte(n>>8), byte(n)
	for i := 5; i < len(b); i++ {
		b[i] = 0xaa
	}
	return b
}

// splitBytes turns raw bytes into a MultiBuffer cut at the given offsets.
func splitBytes(data []byte, cuts ...int) buf.MultiBuffer {
	mb := make(buf.MultiBuffer, 0, len(cuts)+1)
	last := 0
	for _, c := range append(cuts, len(data)) {
		mb = append(mb, buf.FromBytes(data[last:c]))
		last = c
	}
	return mb
}

func TestIsCompleteRecord(t *testing.T) {
	two := append(tlsRecord(10), tlsRecord(7)...)
	cases := []struct {
		name string
		mb   buf.MultiBuffer
		want bool
	}{
		{"empty", nil, true},
		{"one record", splitBytes(tlsRecord(10)), true},
		{"two records", splitBytes(two), true},
		{"header split", splitBytes(two, 2, 5), true},
		{"body split", splitBytes(two, 8, 20), true},
		{"truncated body", splitBytes(two[:len(two)-1]), false},
		{"header only", splitBytes([]byte{0x17, 0x03}), false},
		{"bad version", splitBytes([]byte{0x16, 0x03, 0x03, 0x00, 0x01, 0xaa}), false},
	}
	for _, c := range cases {
		if got := IsCompleteRecord(c.mb); got != c.want {
			t.Errorf("%s: expected %v, got %v", c.name, c.want, got)
		}
		buf.ReleaseMulti(c.mb)
	}
}

func TestLastTLSRecordStart(t *testing.T) {
	cases := [][]byte{
		nil,
		bytes.Repeat([]byte{0x00}, 100),
		{0x17, 0x03, 0x03, 0x00, 0x00},
		{0x17, 0x03, 0x00, 0x17, 0x03, 0x03, 0x00, 0x00},
		{0x17, 0x03, 0x03, 0x17},
		append(bytes.Repeat([]byte{0x17}, 50), 0x03, 0x03),
	}
	for i, c := range cases {
		got, want := lastTLSRecordStart(c), bytes.LastIndex(c, TlsApplicationDataStart)
		if got != want {
			t.Errorf("case %d: expected %d, got %d", i, want, got)
		}
	}
}

func TestReshapeMultiBuffer(t *testing.T) {
	payload := make([]byte, buf.Size)
	for i := range payload {
		payload[i] = 0x11
	}
	const index = buf.Size - 100
	copy(payload[index:], TlsApplicationDataStart)

	b := buf.New()
	b.Write(payload)
	mb := ReshapeMultiBuffer(context.Background(), buf.MultiBuffer{b})

	if len(mb) != 2 {
		t.Fatalf("expected 2 buffers, got %d", len(mb))
	}
	if mb[0].Len() != index {
		t.Errorf("expected first part of %d bytes, got %d", index, mb[0].Len())
	}
	if !bytes.Equal(append(mb[0].Bytes(), mb[1].Bytes()...), payload) {
		t.Error("reshape corrupted the payload")
	}
	buf.ReleaseMulti(mb)
}

// observerConn is a wrapper that only watches the connection it wraps, like the
// tracking wrapper the outbound handler puts around every connection it dials.
type observerConn struct {
	net.Conn
}

func (c *observerConn) Unwrap() net.Conn            { return c.Conn }
func (c *observerConn) UnwrapTransparent() net.Conn { return c.Conn }

// opaqueConn is a wrapper that can be unwrapped for type checks but does not
// declare that it leaves the bytes alone, as a masking wrapper would.
type opaqueConn struct {
	net.Conn
}

func (c *opaqueConn) Unwrap() net.Conn { return c.Conn }

// TestUnwrapRawConnKeepsOpaqueWrappers checks that UnwrapRawConn stops at a
// wrapper that is only a stat.Unwrapper: reading or writing underneath it would
// bypass whatever it does to the bytes.
func TestUnwrapRawConnKeepsOpaqueWrappers(t *testing.T) {
	left, right := gonet.Pipe()
	defer left.Close()
	defer right.Close()

	opaque := &opaqueConn{Conn: left}
	for name, conn := range map[string]net.Conn{
		"opaque":          opaque,
		"tracked, opaque": &observerConn{Conn: opaque},
	} {
		if raw, _, _ := UnwrapRawConn(conn); raw != opaque {
			t.Errorf("%s: UnwrapRawConn returned %T, want the opaque wrapper", name, raw)
		}
	}
}

// TestUnwrapRawConnPeelsObservers checks that UnwrapRawConn reaches the raw
// connection through the wrappers that only watch it. Stopping at one of those
// made XTLS Vision write its direct-copy traffic into the TLS conn underneath,
// which the peer then read as TLS records (remote error: tls: bad record MAC).
func TestUnwrapRawConnPeelsObservers(t *testing.T) {
	left, right := gonet.Pipe()
	defer left.Close()
	defer right.Close()

	readCounter := new(counter)
	writeCounter := new(counter)

	for name, conn := range map[string]net.Conn{
		"bare":             left,
		"tracked":          &observerConn{Conn: left},
		"tracked twice":    &observerConn{Conn: &observerConn{Conn: left}},
		"counted, tracked": &stat.CounterConnection{Connection: &observerConn{Conn: left}, ReadCounter: readCounter, WriteCounter: writeCounter},
		"tracked, counted": &observerConn{Conn: &stat.CounterConnection{Connection: left, ReadCounter: readCounter, WriteCounter: writeCounter}},
	} {
		raw, rc, wc := UnwrapRawConn(conn)
		if raw != left {
			t.Errorf("%s: UnwrapRawConn returned %T, want the raw connection", name, raw)
		}
		if strings.Contains(name, "counted") {
			if rc != readCounter || wc != writeCounter {
				t.Errorf("%s: UnwrapRawConn lost the statistics counters", name)
			}
		}
	}
}

// counter is a stats.Counter that only has to exist.
type counter struct{ n int64 }

func (c *counter) Value() int64      { return c.n }
func (c *counter) Set(v int64) int64 { old := c.n; c.n = v; return old }
func (c *counter) Add(v int64) int64 { c.n += v; return c.n }
