package runtime

import (
	"context"
	go_errors "errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeComponent struct {
	starts   atomic.Int32
	closes   atomic.Int32
	startErr error
	onStart  func()
	order    *[]string
	orderMu  *sync.Mutex
	name     string
}

func (c *fakeComponent) record(event string) {
	if c.order == nil {
		return
	}
	c.orderMu.Lock()
	*c.order = append(*c.order, event+" "+c.name)
	c.orderMu.Unlock()
}

func (c *fakeComponent) Start() error {
	c.starts.Add(1)
	c.record("start")
	if c.onStart != nil {
		c.onStart()
	}
	return c.startErr
}

func (c *fakeComponent) Close() error {
	c.closes.Add(1)
	c.record("close")
	return nil
}

func TestInstanceStartsOnce(t *testing.T) {
	s := NewInstance(context.Background())
	c := &fakeComponent{}
	s.AddComponents(c)

	if got := s.State(); got != StateCreated {
		t.Fatalf("state = %v, want created", got)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if !s.IsRunning() {
		t.Fatal("instance is not running after Start")
	}
	if err := s.Start(); !go_errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("second Start = %v, want ErrAlreadyStarted", err)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("component started %d times", n)
	}
	if !s.IsRunning() {
		t.Fatal("a second Start stopped the running instance")
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); !go_errors.Is(err, ErrClosed) {
		t.Fatalf("Start after Close = %v, want ErrClosed", err)
	}
	if n := c.starts.Load(); n != 1 {
		t.Fatalf("component started %d times", n)
	}
}

func TestInstanceIsNotRunningWhileStarting(t *testing.T) {
	s := NewInstance(context.Background())
	var during State
	var running bool
	s.AddComponents(&fakeComponent{onStart: func() {
		during = s.State()
		running = s.IsRunning()
	}})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if during != StateStarting || running {
		t.Fatalf("while starting: state %v, running %v", during, running)
	}
}

func TestInstanceStartFailureClosesInReverseOrder(t *testing.T) {
	var order []string
	var mu sync.Mutex
	failure := go_errors.New("boom")
	s := NewInstance(context.Background())
	a := &fakeComponent{name: "a", order: &order, orderMu: &mu}
	b := &fakeComponent{name: "b", order: &order, orderMu: &mu, startErr: failure}
	c := &fakeComponent{name: "c", order: &order, orderMu: &mu}
	s.AddComponents(a, b, c)

	if err := s.Start(); !go_errors.Is(err, failure) {
		t.Fatalf("Start = %v, want %v", err, failure)
	}
	if got := s.State(); got != StateClosed {
		t.Fatalf("state after failed Start = %v, want closed", got)
	}
	if c.starts.Load() != 0 {
		t.Fatal("component after the failing one was started")
	}
	want := []string{"start a", "start b", "close c", "close b", "close a"}
	if len(order) != len(want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if a.closes.Load() != 1 {
		t.Fatalf("component closed %d times", a.closes.Load())
	}
}

func TestInstanceCloseBeforeStart(t *testing.T) {
	s := NewInstance(context.Background())
	c := &fakeComponent{}
	s.AddComponents(c)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if c.closes.Load() != 1 || c.starts.Load() != 0 {
		t.Fatalf("starts %d closes %d", c.starts.Load(), c.closes.Load())
	}
	if err := s.Start(); !go_errors.Is(err, ErrClosed) {
		t.Fatalf("Start = %v, want ErrClosed", err)
	}
}

func TestInstanceConcurrentCloseClosesOnce(t *testing.T) {
	s := NewInstance(context.Background())
	c := &fakeComponent{}
	s.AddComponents(c)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Close()
		}()
	}
	wg.Wait()
	if n := c.closes.Load(); n != 1 {
		t.Fatalf("component closed %d times", n)
	}
}

func TestInstanceCloseDuringStart(t *testing.T) {
	s := NewInstance(context.Background())
	entered := make(chan struct{})
	first := &fakeComponent{onStart: func() {
		close(entered)
		// A component that starts slowly but honors cancellation.
		<-s.Ctx.Done()
	}}
	second := &fakeComponent{}
	s.AddComponents(first, second)

	startErr := make(chan error, 1)
	go func() { startErr <- s.Start() }()
	<-entered

	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()

	select {
	case err := <-startErr:
		if !go_errors.Is(err, context.Canceled) {
			t.Fatalf("Start = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after Close")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	if second.starts.Load() != 0 {
		t.Fatal("component started after Close")
	}
	if first.closes.Load() != 1 || second.closes.Load() != 1 {
		t.Fatalf("closes: %d %d", first.closes.Load(), second.closes.Load())
	}
	if s.IsRunning() {
		t.Fatal("instance reports running after Close")
	}
}

func TestInstanceParentCancelBeforeStart(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	s := NewInstance(parent)
	c := &fakeComponent{}
	s.AddComponents(c)
	cancel()
	if err := s.Start(); !go_errors.Is(err, context.Canceled) {
		t.Fatalf("Start = %v, want context.Canceled", err)
	}
	if c.starts.Load() != 0 || c.closes.Load() != 1 {
		t.Fatalf("starts %d closes %d", c.starts.Load(), c.closes.Load())
	}
	if s.State() != StateClosed {
		t.Fatalf("state = %v, want closed", s.State())
	}
}

func TestInstanceAddComponentsAfterStartPanics(t *testing.T) {
	s := NewInstance(context.Background())
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer func() {
		if recover() == nil {
			t.Fatal("AddComponents after Start did not panic")
		}
	}()
	s.AddComponents(&fakeComponent{})
}
