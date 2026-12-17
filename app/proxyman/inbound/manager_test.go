package inbound

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// fakeProxy is an inbound proxy that starts its own listener, like TUN, and
// whose Start can block or fail.
type fakeProxy struct {
	gate     chan struct{}
	startErr error
	started  atomic.Int32
	closed   atomic.Int32
}

func (*fakeProxy) Network() []net.Network { return []net.Network{net.Network_TCP} }
func (*fakeProxy) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

func (p *fakeProxy) Start() error {
	if p.gate != nil {
		<-p.gate
	}
	if p.startErr != nil {
		return p.startErr
	}
	p.started.Add(1)
	return nil
}

func (p *fakeProxy) Close() error {
	p.closed.Add(1)
	return nil
}

func newFakeInbound(tag string, p *fakeProxy) *AlwaysOnInboundHandler {
	h := &AlwaysOnInboundHandler{Tag: tag, Proxy: p}
	h.Ctx, h.cancel = context.WithCancel(context.Background())
	h.closeOnce = sync.OnceValue(h.closeResources)
	return h
}

func newRunningInboundManager(t *testing.T) *Manager {
	t.Helper()
	m, err := New(context.Background(), &proxyman.InboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestInboundAddHandlerStartsOutsideTheLock(t *testing.T) {
	m := newRunningInboundManager(t)
	ctx := context.Background()
	if err := m.AddHandler(ctx, newFakeInbound("other", &fakeProxy{})); err != nil {
		t.Fatal(err)
	}
	slowProxy := &fakeProxy{gate: make(chan struct{})}
	slow := newFakeInbound("slow", slowProxy)
	added := make(chan error, 1)
	go func() { added <- m.AddHandler(ctx, slow) }()
	for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		m.access.RLock()
		_, pending := m.reserved["slow"]
		m.access.RUnlock()
		if pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("AddHandler did not reserve the tag")
		}
	}

	done := make(chan struct{})
	duplicate := &fakeProxy{}
	go func() {
		defer close(done)
		if _, err := m.GetHandler(ctx, "other"); err != nil {
			t.Error(err)
		}
		if _, err := m.GetHandler(ctx, "slow"); err == nil {
			t.Error("a handler that has not started is visible")
		}
		if err := m.AddHandler(ctx, newFakeInbound("slow", duplicate)); err == nil {
			t.Error("a second handler claimed a tag being added")
		}
		if err := m.RemoveHandler(ctx, "other"); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the manager blocked while a handler was starting")
	}
	if duplicate.closed.Load() != 1 {
		t.Error("the refused duplicate handler was not closed")
	}

	close(slowProxy.gate)
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	if h, err := m.GetHandler(ctx, "slow"); err != nil || h != slow {
		t.Fatal("the slow handler was not added")
	}
}

func TestInboundAddHandlerThatFailsToStartIsClosedAndInvisible(t *testing.T) {
	m := newRunningInboundManager(t)
	ctx := context.Background()
	failure := errors.New("listen failed")
	proxy := &fakeProxy{startErr: failure}
	if err := m.AddHandler(ctx, newFakeInbound("x", proxy)); !errors.Is(err, failure) {
		t.Fatalf("AddHandler error = %v, want the start error", err)
	}
	if proxy.closed.Load() == 0 {
		t.Fatal("the handler that failed to start was not closed")
	}
	if _, err := m.GetHandler(ctx, "x"); err == nil || len(m.ListHandlers(ctx)) != 0 {
		t.Fatal("a handler that failed to start is visible")
	}
	if err := m.AddHandler(ctx, newFakeInbound("x", &fakeProxy{})); err != nil {
		t.Fatalf("the tag of a failed handler stayed taken: %v", err)
	}
}

func TestInboundAddHandlerRacingCloseLeavesNothingRunning(t *testing.T) {
	for range 20 {
		m := newRunningInboundManager(t)
		proxies := make([]*fakeProxy, 50)
		var wg sync.WaitGroup
		for i := range proxies {
			proxies[i] = &fakeProxy{}
			h := newFakeInbound(fmt.Sprint("h", i), proxies[i])
			wg.Go(func() { m.AddHandler(context.Background(), h) })
		}
		wg.Go(func() { m.Close() })
		wg.Wait()
		for i, p := range proxies {
			if p.started.Load() > 0 && p.closed.Load() == 0 {
				t.Fatalf("handler h%d was left running", i)
			}
		}
	}
}
