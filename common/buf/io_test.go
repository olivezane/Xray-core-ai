package buf_test

import (
	"crypto/tls"
	"errors"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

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

type testCounter struct{ atomic.Int64 }

func (c *testCounter) Value() int64      { return c.Load() }
func (c *testCounter) Set(v int64) int64 { return c.Swap(v) }
func (c *testCounter) Add(d int64) int64 { return c.Int64.Add(d) - d }

type slowReader struct{ calls int }

func (r *slowReader) ReadMultiBuffer() (MultiBuffer, error) {
	r.calls++
	time.Sleep(2 * time.Second)
	return MultiBuffer{FromBytes([]byte("abc"))}, io.EOF
}

// A read is returned once, by whichever call collects it, a zero timeout only
// polls, and every byte is counted once.
func TestTimeoutWrapperReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &slowReader{}
		counter := new(testCounter)
		r := &TimeoutWrapperReader{Reader: source, Counter: counter}
		timeout := func(d time.Duration) {
			t.Helper()
			mb, err := r.ReadMultiBufferTimeout(d)
			if mb != nil || !errors.Is(err, ErrReadTimeout) {
				t.Fatalf("timeout returned %v, %v", mb, err)
			}
		}
		reads := 0
		check := func(mb MultiBuffer, err error) {
			t.Helper()
			defer ReleaseMulti(mb)
			reads++
			if !errors.Is(err, io.EOF) || mb.String() != "abc" {
				t.Fatalf("read %d returned %v, %v", reads, mb, err)
			}
			if source.calls != reads || counter.Value() != int64(3*reads) {
				t.Fatalf("after %d reads got %d calls and %d bytes", reads, source.calls, counter.Value())
			}
		}

		timeout(time.Second)
		timeout(0)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		check(r.ReadMultiBufferTimeout(0)) // collect the completed read
		timeout(0)
		check(r.ReadMultiBuffer()) // wait for the pending read
		check(r.ReadMultiBufferTimeout(3 * time.Second))
		check(r.ReadMultiBuffer())
	})
}

type readyReader struct{}

func (readyReader) ReadMultiBuffer() (MultiBuffer, error) {
	return MultiBuffer{FromBytes([]byte("x"))}, nil
}

// A read that completes before the deadline leaves no goroutine behind.
func TestTimeoutWrapperReaderLeavesNoGoroutine(t *testing.T) {
	r := &TimeoutWrapperReader{Reader: readyReader{}}
	before := runtime.NumGoroutine()
	for range 100 {
		mb, err := r.ReadMultiBufferTimeout(time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ReleaseMulti(mb)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+5 {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines before, %d after 100 reads", before, runtime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) { return f(p) }

// A writer that takes nothing and reports no error ends the write instead of
// being asked again forever.
func TestWriteAllBytesNoProgress(t *testing.T) {
	var calls int
	w := writeFunc(func([]byte) (int, error) {
		calls++
		if calls > 2 {
			t.Fatal("retried a write that made no progress")
		}
		return 2 - calls, nil
	})
	c := new(testCounter)
	err := WriteAllBytes(w, []byte("ab"), c)
	if !errors.Is(err, io.ErrShortWrite) || c.Value() != 1 {
		t.Fatalf("wrote %d bytes, error %v", c.Value(), err)
	}
}
