package outbound

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
)

// fakeHandler is an outbound handler whose Start can block or fail.
type fakeHandler struct {
	tag      string
	gate     chan struct{} // Start waits for it to close, if set
	startErr error
	started  atomic.Int32
	closed   atomic.Int32
}

func (h *fakeHandler) Tag() string { return h.tag }
func (h *fakeHandler) Start() error {
	if h.gate != nil {
		<-h.gate
	}
	if h.startErr != nil {
		return h.startErr
	}
	h.started.Add(1)
	return nil
}

func (h *fakeHandler) Close() error {
	h.closed.Add(1)
	return nil
}
func (*fakeHandler) Dispatch(context.Context, *buf.Link)  {}
func (*fakeHandler) SenderSettings() *serial.TypedMessage { return nil }
func (*fakeHandler) ProxySettings() *serial.TypedMessage  { return nil }

func newRunningManager(t *testing.T) *Manager {
	t.Helper()
	m, err := New(context.Background(), &proxyman.OutboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	return m
}

// within fails the test if f does not return within a second.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		f()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("%s blocked while a handler was starting", what)
	}
}

func TestAddHandlerStartsOutsideTheLock(t *testing.T) {
	m := newRunningManager(t)
	if err := m.AddHandler(context.Background(), &fakeHandler{tag: "other"}); err != nil {
		t.Fatal(err)
	}
	slow := &fakeHandler{tag: "slow", gate: make(chan struct{})}
	added := make(chan error, 1)
	go func() { added <- m.AddHandler(context.Background(), slow) }()

	// Wait until the slow handler holds its tag, then use the manager.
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
	within(t, "lookups", func() {
		if m.GetHandler("other") == nil || len(m.Select([]string{"o"})) != 1 || len(m.ListHandlers(context.Background())) != 1 {
			t.Error("lookups saw the wrong handlers")
		}
		if m.GetHandler("slow") != nil {
			t.Error("a handler that has not started is visible")
		}
	})
	within(t, "adding a handler with another tag", func() {
		if err := m.AddHandler(context.Background(), &fakeHandler{tag: "third"}); err != nil {
			t.Error(err)
		}
	})
	within(t, "adding a handler with the same tag", func() {
		if err := m.AddHandler(context.Background(), &fakeHandler{tag: "slow"}); err == nil {
			t.Error("a second handler claimed a tag being added")
		}
	})

	close(slow.gate)
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	if m.GetHandler("slow") != slow || slow.started.Load() != 1 {
		t.Fatal("the slow handler was not added and started")
	}
}

func TestAddHandlerThatFailsToStartIsNeverVisible(t *testing.T) {
	m := newRunningManager(t)
	failure := errors.New("start failed")
	broken := &fakeHandler{tag: "x", startErr: failure}
	if err := m.AddHandler(context.Background(), broken); !errors.Is(err, failure) {
		t.Fatalf("AddHandler error = %v, want the start error", err)
	}
	if m.GetHandler("x") != nil || m.GetDefaultHandler() != nil || len(m.Select([]string{"x"})) != 0 {
		t.Fatal("a handler that failed to start is visible")
	}
	good := &fakeHandler{tag: "x"}
	if err := m.AddHandler(context.Background(), good); err != nil {
		t.Fatalf("the tag of a failed handler stayed taken: %v", err)
	}
	if m.GetHandler("x") != good {
		t.Fatal("the replacement handler is not registered")
	}
}

func TestRemoveHandlerIfCurrentKeepsANewerHandler(t *testing.T) {
	m := newRunningManager(t)
	old, newer := &fakeHandler{tag: "reverse"}, &fakeHandler{tag: "reverse"}
	if err := m.AddHandler(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveHandler(context.Background(), "reverse"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddHandler(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	m.RemoveHandlerIfCurrent(old)
	if m.GetHandler("reverse") != newer {
		t.Fatal("removing the old handler removed the newer one with its tag")
	}
	m.RemoveHandlerIfCurrent(newer)
	if m.GetHandler("reverse") != nil {
		t.Fatal("RemoveHandlerIfCurrent kept the current handler")
	}
}

func TestRemovingTheDefaultHandler(t *testing.T) {
	m := newRunningManager(t)
	first, second, third := &fakeHandler{tag: "first"}, &fakeHandler{tag: "second"}, &fakeHandler{tag: "third"}
	for _, h := range []*fakeHandler{first, second} {
		if err := m.AddHandler(context.Background(), h); err != nil {
			t.Fatal(err)
		}
	}
	if m.GetDefaultHandler() != first {
		t.Fatal("the first handler is not the default")
	}
	if err := m.RemoveHandler(context.Background(), "first"); err != nil {
		t.Fatal(err)
	}
	// Existing behavior: no other handler is promoted, and the next one
	// added becomes the default.
	if m.GetDefaultHandler() != nil {
		t.Fatal("a remaining handler was promoted to default")
	}
	if err := m.AddHandler(context.Background(), third); err != nil {
		t.Fatal(err)
	}
	if m.GetDefaultHandler() != third {
		t.Fatal("the next handler added did not become the default")
	}
}

// Handlers added while the manager closes must end closed, whichever of the
// two gets the lock first.
func TestAddHandlerRacingCloseLeavesNothingRunning(t *testing.T) {
	for range 20 {
		m := newRunningManager(t)
		handlers := make([]*fakeHandler, 50)
		var wg sync.WaitGroup
		for i := range handlers {
			handlers[i] = &fakeHandler{tag: fmt.Sprint("h", i)}
			h := handlers[i]
			wg.Go(func() { m.AddHandler(context.Background(), h) })
		}
		wg.Go(func() { m.Close() })
		wg.Wait()
		for _, h := range handlers {
			if h.started.Load() > h.closed.Load() {
				t.Fatalf("handler %s was started %d times and closed %d", h.tag, h.started.Load(), h.closed.Load())
			}
		}
	}
}

func TestConcurrentHandlerChangesAndLookups(t *testing.T) {
	m := newRunningManager(t)
	ctx := context.Background()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				tag := fmt.Sprint("w", w, "-", i%8)
				h := &fakeHandler{tag: tag}
				if m.AddHandler(ctx, h) == nil && i%3 == 0 {
					m.RemoveHandlerIfCurrent(h)
				} else {
					m.RemoveHandler(ctx, tag)
				}
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, tag := range m.Select([]string{"w1", "w2"}) {
					m.GetHandler(tag)
				}
				m.ListHandlers(ctx)
				m.GetDefaultHandler()
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}
