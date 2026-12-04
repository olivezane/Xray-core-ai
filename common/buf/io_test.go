package buf_test

import (
	"crypto/tls"
	"io"
	"testing"

	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

// wrappedConn hides a connection the way the tracker does, with an Unwrap method.
type wrappedConn struct {
	net.Conn
}

func (c *wrappedConn) Unwrap() net.Conn {
	return c.Conn
}

func TestWriterCreation(t *testing.T) {
	tcpServer := tcp.Server{}
	dest, err := tcpServer.Start()
	if err != nil {
		t.Fatal("failed to start tcp server: ", err)
	}
	defer tcpServer.Close()

	conn, err := net.Dial("tcp", dest.NetAddr())
	if err != nil {
		t.Fatal("failed to dial a TCP connection: ", err)
	}
	defer conn.Close()

	{
		writer := NewWriter(conn)
		if _, ok := writer.(*BufferToBytesWriter); !ok {
			t.Fatal("writer is not a BufferToBytesWriter")
		}

		writer2 := NewWriter(writer.(io.Writer))
		if writer2 != writer {
			t.Fatal("writer is not reused")
		}
	}

	// The connection tracker wraps every dialed connection: the wrapper must not hide
	// the TCP connection underneath, or every write loses writev.
	{
		writer := NewWriter(&wrappedConn{Conn: conn})
		b2b, ok := writer.(*BufferToBytesWriter)
		if !ok {
			t.Fatal("a wrapped TCP connection is not written with writev")
		}
		if _, wrapped := b2b.Writer.(*wrappedConn); wrapped {
			t.Fatal("the writer still writes through the wrapper")
		}
	}

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()

	{
		writer := NewWriter(tlsConn)
		if _, ok := writer.(*SequentialWriter); !ok {
			t.Fatal("writer is not a SequentialWriter")
		}
	}
}
