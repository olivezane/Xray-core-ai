package core_test

import (
	"context"
	"crypto/rand"
	go_errors "errors"
	stdnet "net"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
)

// startUDPEcho echoes every datagram, whatever its size, and reports the
// size of each one it receives.
func startUDPEcho(t *testing.T) (*stdnet.UDPAddr, <-chan int) {
	t.Helper()
	conn, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	sizes := make(chan int, 64)
	go func() {
		b := make([]byte, 65536)
		for {
			n, addr, err := conn.ReadFromUDP(b)
			if err != nil {
				return
			}
			sizes <- n
			conn.WriteToUDP(b[:n], addr)
		}
	}()
	return conn.LocalAddr().(*stdnet.UDPAddr), sizes
}

func startUDPInstance(t *testing.T) *core.Instance {
	t.Helper()
	server, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&freedom.Config{
				Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
			}),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

func TestDialUDPDatagramSizes(t *testing.T) {
	echo, sizes := startUDPEcho(t)
	conn, err := core.DialUDP(context.Background(), startUDPInstance(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	for _, size := range []int{1, 8191, buf.Size} {
		payload := make([]byte, size)
		rand.Read(payload)
		n, err := conn.WriteTo(payload, echo)
		if err != nil || n != size {
			t.Fatalf("WriteTo(%d bytes) = %d, %v", size, n, err)
		}
		select {
		case got := <-sizes:
			if got != size {
				t.Fatalf("sent %d bytes, the server received %d", size, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the %d-byte datagram did not arrive", size)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		receive := make([]byte, 65536)
		n, _, err = conn.ReadFrom(receive)
		if err != nil || n != size || string(receive[:n]) != string(payload) {
			t.Fatalf("echo of %d bytes: read %d, %v", size, n, err)
		}
	}

	for _, size := range []int{buf.Size + 1, 16384, 65507, 70000} {
		n, err := conn.WriteTo(make([]byte, size), echo)
		if err == nil || n != 0 {
			t.Fatalf("WriteTo(%d bytes) = %d, %v; want a refusal", size, n, err)
		}
	}
	select {
	case got := <-sizes:
		t.Fatalf("a refused datagram reached the server with %d bytes", got)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestDialUDPReadDeadline(t *testing.T) {
	conn, err := core.DialUDP(context.Background(), startUDPInstance(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// A deadline set while a read waits wakes it.
	result := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 16))
		result <- err
	}()
	time.Sleep(50 * time.Millisecond)
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	select {
	case err := <-result:
		if !go_errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ReadFrom = %v, want os.ErrDeadlineExceeded", err)
		}
		var timeout interface{ Timeout() bool }
		if !go_errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatal("the deadline error is not a timeout")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a new deadline did not wake a waiting read")
	}

	// A passed deadline fails at once; clearing it makes the conn usable again.
	if _, _, err := conn.ReadFrom(make([]byte, 16)); !go_errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom after the deadline = %v", err)
	}
	conn.SetDeadline(time.Time{})
	echo, _ := startUDPEcho(t)
	if _, err := conn.WriteTo([]byte("ping"), echo); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := conn.ReadFrom(make([]byte, 16)); err != nil || n != 4 {
		t.Fatalf("ReadFrom after clearing the deadline = %d, %v", n, err)
	}

	conn.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := conn.WriteTo([]byte("ping"), echo); !go_errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteTo after the write deadline = %v", err)
	}
}

func TestDialUDPCloseWakesRead(t *testing.T) {
	conn, err := core.DialUDP(context.Background(), startUDPInstance(t))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Hour))
	result := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 16))
		result <- err
	}()
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("ReadFrom succeeded on a closed conn")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not wake a waiting read")
	}
}
