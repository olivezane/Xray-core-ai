package cnc_test

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
)

type closeCounter struct{ n atomic.Int32 }

func (c *closeCounter) Close() error {
	c.n.Add(1)
	return nil
}

// pipePair returns a connection over two pipes and the far ends of them:
// what the connection writes comes out of sent, and what is written to
// receive comes out of the connection.
func pipePair(opts ...cnc.ConnectionOption) (conn net.Conn, sent *pipe.Reader, receive *pipe.Writer) {
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	opts = append([]cnc.ConnectionOption{cnc.ConnectionInputMulti(upWriter), cnc.ConnectionOutputMulti(downReader)}, opts...)
	return cnc.NewConnection(opts...), upReader, downWriter
}

func readAll(t *testing.T, r buf.Reader, n int) []byte {
	t.Helper()
	var got []byte
	for len(got) < n {
		mb, err := r.ReadMultiBuffer()
		for _, b := range mb {
			got = append(got, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			t.Fatalf("read %d of %d bytes: %v", len(got), n, err)
		}
	}
	return got
}

func TestConnectionWriteKeepsLargePayloadWhole(t *testing.T) {
	conn, sent, _ := pipePair()
	defer conn.Close()
	payload := make([]byte, 3*buf.Size+17)
	for i := range payload {
		payload[i] = byte(i)
	}
	n, err := conn.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := readAll(t, sent, len(payload)); !bytes.Equal(got, payload) {
		t.Fatal("the payload came out changed")
	}
}

func TestConnectionReadInPieces(t *testing.T) {
	conn, _, receive := pipePair()
	defer conn.Close()
	receive.WriteMultiBuffer(buf.MergeBytes(nil, []byte("hello world")))
	var got []byte
	small := make([]byte, 4)
	for len(got) < 11 {
		n, err := conn.Read(small)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, small[:n]...)
	}
	if string(got) != "hello world" {
		t.Fatalf("read %q", got)
	}
}

func TestConnectionUDPReadsOneDatagramAtATime(t *testing.T) {
	upReader, upWriter := pipe.New()
	defer upReader.Interrupt()
	downReader, downWriter := pipe.New()
	conn := cnc.NewConnection(cnc.ConnectionInputMulti(upWriter), cnc.ConnectionOutputMultiUDP(downReader))
	defer conn.Close()

	first, second := buf.New(), buf.New()
	first.Write([]byte("first"))
	second.Write([]byte("second"))
	downWriter.WriteMultiBuffer(buf.MultiBuffer{first, second})

	b := make([]byte, 64)
	for _, want := range []string{"first", "second"} {
		n, err := conn.Read(b)
		if err != nil || string(b[:n]) != want {
			t.Fatalf("Read = %q, %v; want %q alone", b[:n], err, want)
		}
	}
}

func TestConnectionEOF(t *testing.T) {
	conn, _, receive := pipePair()
	defer conn.Close()
	receive.WriteMultiBuffer(buf.MergeBytes(nil, []byte("last")))
	receive.Close()
	b := make([]byte, 16)
	n, err := conn.Read(b)
	if err != nil || string(b[:n]) != "last" {
		t.Fatalf("Read = %q, %v", b[:n], err)
	}
	if _, err := conn.Read(b); err != io.EOF {
		t.Fatalf("Read after the end = %v, want io.EOF", err)
	}
}

func TestConnectionCloseWakesReadAndRefusesWrites(t *testing.T) {
	onClose := &closeCounter{}
	conn, sent, _ := pipePair(cnc.ConnectionOnClose(onClose))

	result := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 16))
		result <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a read woken by Close succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not wake a blocked read")
	}
	if onClose.n.Load() != 1 {
		t.Fatalf("onClose ran %d times", onClose.n.Load())
	}
	if _, err := conn.Write([]byte("late")); err != io.ErrClosedPipe {
		t.Fatalf("Write after Close = %v, want io.ErrClosedPipe", err)
	}
	if err := conn.(buf.Writer).WriteMultiBuffer(buf.MergeBytes(nil, []byte("late"))); err != io.ErrClosedPipe {
		t.Fatalf("WriteMultiBuffer after Close = %v, want io.ErrClosedPipe", err)
	}
	// Closing the connection closed its writer: the far end sees the end.
	if _, err := sent.ReadMultiBuffer(); err != io.EOF {
		t.Fatalf("far end read %v, want io.EOF", err)
	}
}

func TestConnectionAddresses(t *testing.T) {
	local := &net.TCPAddr{IP: []byte{10, 0, 0, 1}, Port: 1}
	remote := &net.TCPAddr{IP: []byte{10, 0, 0, 2}, Port: 2}
	conn, _, _ := pipePair(cnc.ConnectionLocalAddr(local), cnc.ConnectionRemoteAddr(remote))
	defer conn.Close()
	if conn.LocalAddr() != local || conn.RemoteAddr() != remote {
		t.Fatalf("addresses %v %v", conn.LocalAddr(), conn.RemoteAddr())
	}

	plain, _, _ := pipePair()
	defer plain.Close()
	if plain.LocalAddr() == nil || plain.RemoteAddr() == nil {
		t.Fatal("a connection without addresses returns nil ones")
	}
}

func TestConnectionOverIOStreams(t *testing.T) {
	var out bytes.Buffer
	conn := cnc.NewConnection(cnc.ConnectionInput(&out), cnc.ConnectionOutput(bytes.NewReader([]byte("from reader"))))
	defer conn.Close()
	if _, err := conn.Write([]byte("to writer")); err != nil {
		t.Fatal(err)
	}
	if out.String() != "to writer" {
		t.Fatalf("writer got %q", out.String())
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "from reader" {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
}
