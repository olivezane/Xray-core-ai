package internet

import (
	"context"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

func TestDialerControllerRegistration(t *testing.T) {
	before := len(DialerControllers())
	var calls []string
	first, err := AddDialerController(func(string, string, syscall.RawConn) error {
		calls = append(calls, "first")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := AddDialerController(func(string, string, syscall.RawConn) error {
		calls = append(calls, "second")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, ctl := range DialerControllers()[before:] {
		_ = ctl("tcp", "127.0.0.1:1", nil)
	}
	if len(calls) != 2 || calls[0] != "first" || calls[1] != "second" {
		t.Fatalf("controllers ran as %v", calls)
	}

	snapshot := DialerControllers()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(DialerControllers()); got != before+1 {
		t.Fatalf("%d controllers after unregistering one, want %d", got, before+1)
	}
	if len(snapshot) != before+2 {
		t.Fatal("unregistering changed an earlier snapshot")
	}
	calls = nil
	for _, ctl := range DialerControllers()[before:] {
		_ = ctl("tcp", "127.0.0.1:1", nil)
	}
	if len(calls) != 1 || calls[0] != "second" {
		t.Fatalf("controllers ran as %v after unregistering", calls)
	}
	second.Close()
	if got := len(DialerControllers()); got != before {
		t.Fatalf("%d controllers left, want %d", got, before)
	}
}

func TestDialerControllerUnregisteredIsNotRun(t *testing.T) {
	var ran atomic.Int32
	registration, err := AddDialerController(func(string, string, syscall.RawConn) error {
		ran.Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	registration.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr)
	conn, err := DialSystem(context.Background(), net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port)), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if ran.Load() != 0 {
		t.Fatal("an unregistered controller ran on a new dial")
	}
}

func TestDialerControllerCustomDialerRegistersNothing(t *testing.T) {
	before := len(DialerControllers())
	UseAlternativeSystemDialer(WithAdapter(nil))
	defer UseAlternativeSystemDialer(nil)
	if _, err := AddDialerController(func(string, string, syscall.RawConn) error { return nil }); err == nil {
		t.Fatal("registering with a custom dialer succeeded")
	}
	if got := len(DialerControllers()); got != before {
		t.Fatalf("%d controllers after a refused registration, want %d", got, before)
	}
}

func TestDialerControllerConcurrent(t *testing.T) {
	before := len(DialerControllers())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 125 {
				registration, err := AddDialerController(func(string, string, syscall.RawConn) error { return nil })
				if err != nil {
					t.Error(err)
					return
				}
				registration.Close()
			}
		}()
		go func() {
			defer wg.Done()
			for range 125 {
				for _, ctl := range DialerControllers() {
					_ = ctl("tcp", "127.0.0.1:1", nil)
				}
			}
		}()
	}
	wg.Wait()
	if got := len(DialerControllers()); got != before {
		t.Fatalf("%d controllers after 1000 register/unregister rounds, want %d", got, before)
	}
}
