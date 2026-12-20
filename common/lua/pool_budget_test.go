package lua

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	glua "github.com/yuin/gopher-lua"
)

func newBudgetPool(t *testing.T, timeout time.Duration, opts ...PoolOption) *Pool {
	t.Helper()
	pool, err := NewPool(context.Background(), timeout, func(context.Context) (*glua.LState, error) {
		return glua.NewState(), nil
	}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func waitForWaiters(t *testing.T, pool *Pool, n int) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); pool.Stats().Waiting != n; {
		if time.Now().After(deadline) {
			t.Fatalf("waiting = %d, want %d", pool.Stats().Waiting, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPoolBudgetValidation(t *testing.T) {
	factory := func(context.Context) (*glua.LState, error) { return glua.NewState(), nil }
	for _, opts := range [][]PoolOption{{WithMaxActive(0)}, {WithMaxNested(-1)}} {
		if _, err := NewPool(context.Background(), time.Second, factory, opts...); err == nil {
			t.Error("NewPool accepted an invalid budget")
		}
	}
}

func TestPoolActiveStatesStayWithinBudget(t *testing.T) {
	const budget = 3
	pool := newBudgetPool(t, 10*time.Second, WithMaxActive(budget))
	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if err := pool.WithState(nil, 0, func(*glua.LState) error {
				n := running.Add(1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				time.Sleep(2 * time.Millisecond)
				running.Add(-1)
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if p := peak.Load(); p > budget {
		t.Fatalf("%d states ran at once, budget %d", p, budget)
	}
	if stats := pool.Stats(); stats.Active != 0 || stats.Waiting != 0 || stats.Busy != 0 {
		t.Fatalf("stats after the calls = %+v", stats)
	}
}

func TestPoolWaitEndsWithReleaseCallerCloseOrTimeout(t *testing.T) {
	hold := func(t *testing.T, pool *Pool) *glua.LState {
		t.Helper()
		state, err := pool.Acquire(nil)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	acquire := func(pool *Pool, ctx context.Context) <-chan error {
		done := make(chan error, 1)
		go func() {
			state, err := pool.Acquire(ctx)
			if err == nil {
				pool.Release(state, true)
			}
			done <- err
		}()
		return done
	}
	result := func(t *testing.T, done <-chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			t.Fatal("Acquire is still waiting")
			return nil
		}
	}

	t.Run("release", func(t *testing.T) {
		pool := newBudgetPool(t, 10*time.Second, WithMaxActive(1))
		state := hold(t, pool)
		done := acquire(pool, nil)
		waitForWaiters(t, pool, 1)
		pool.Release(state, true)
		if err := result(t, done); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("caller", func(t *testing.T) {
		pool := newBudgetPool(t, 10*time.Second, WithMaxActive(1))
		state := hold(t, pool)
		defer pool.Release(state, true)
		ctx, cancel := context.WithCancel(context.Background())
		done := acquire(pool, ctx)
		waitForWaiters(t, pool, 1)
		cancel()
		if err := result(t, done); !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	})
	t.Run("close", func(t *testing.T) {
		pool := newBudgetPool(t, 10*time.Second, WithMaxActive(1))
		state := hold(t, pool)
		done := acquire(pool, nil)
		waitForWaiters(t, pool, 1)
		closed := make(chan struct{})
		go func() {
			pool.Close()
			close(closed)
		}()
		if err := result(t, done); !errors.Is(err, ErrPoolClosed) {
			t.Fatalf("error = %v, want ErrPoolClosed", err)
		}
		pool.Release(state, true)
		<-closed
	})
	t.Run("timeout", func(t *testing.T) {
		pool := newBudgetPool(t, 20*time.Millisecond, WithMaxActive(1))
		state := hold(t, pool)
		defer pool.Release(state, true)
		if err := result(t, acquire(pool, nil)); !errors.Is(err, ErrPoolBusy) {
			t.Fatalf("error = %v, want ErrPoolBusy", err)
		}
		if busy := pool.Stats().Busy; busy != 1 {
			t.Fatalf("busy = %d, want 1", busy)
		}
	})
}

func TestPoolNestedCallsUseTheirOwnBudget(t *testing.T) {
	pool := newBudgetPool(t, 10*time.Second, WithMaxActive(1), WithMaxNested(1))
	var inner, innermost error
	err := pool.WithState(nil, 0, func(L *glua.LState) error {
		if !InCall(L.Context()) {
			t.Error("the state's context is not marked as inside a Lua call")
		}
		// The only top-level state is taken; a nested call must still run.
		inner = pool.WithState(L.Context(), 0, func(L *glua.LState) error {
			if stats := pool.Stats(); stats.Active != 1 || stats.Nested != 1 {
				t.Errorf("stats inside the nested call = %+v", stats)
			}
			started := time.Now()
			innermost = pool.WithState(L.Context(), 0, func(*glua.LState) error { return nil })
			if time.Since(started) > time.Second {
				t.Error("an over-budget nested call waited")
			}
			return nil
		})
		return nil
	})
	if err != nil || inner != nil {
		t.Fatalf("outer = %v, nested = %v", err, inner)
	}
	if !errors.Is(innermost, ErrNestedBudget) {
		t.Fatalf("over-budget nested call error = %v, want ErrNestedBudget", innermost)
	}
	if stats := pool.Stats(); stats.Active != 0 || stats.Nested != 0 || stats.NestedRejected != 1 {
		t.Fatalf("stats after the calls = %+v", stats)
	}
}

func TestPropagateCall(t *testing.T) {
	type key struct{}
	plain := context.WithValue(context.Background(), key{}, "dst")
	if got := PropagateCall(plain, context.Background()); got != plain {
		t.Error("PropagateCall changed a context outside any Lua call")
	}
	var marked context.Context
	pool := newBudgetPool(t, time.Second)
	if err := pool.WithState(nil, 0, func(L *glua.LState) error {
		marked = L.Context()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := PropagateCall(plain, marked)
	if !InCall(got) || got.Value(key{}) != "dst" {
		t.Error("PropagateCall did not mark the rebuilt context")
	}
	if got.Err() != nil || marked.Err() == nil {
		t.Error("PropagateCall carried the call's cancellation")
	}
}

// A waiter without a context of its own waits on the pool context, which
// Close cancels: it must still report ErrPoolClosed, not context.Canceled.
func TestPoolCloseReportsErrPoolClosedToWaitersWithoutContext(t *testing.T) {
	for i := 0; i < 100; i++ {
		pool := newBudgetPool(t, 10*time.Second, WithMaxActive(1))
		state, err := pool.Acquire(nil)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := pool.Acquire(nil)
			done <- err
		}()
		waitForWaiters(t, pool, 1)
		closed := make(chan struct{})
		go func() {
			pool.Close()
			close(closed)
		}()
		var got error
		select {
		case got = <-done:
		case <-time.After(2 * time.Second):
			got = errors.New("Acquire is still waiting")
		}
		pool.Release(state, true)
		<-closed
		if !errors.Is(got, ErrPoolClosed) {
			t.Fatalf("run %d: error = %v, want ErrPoolClosed", i, got)
		}
	}
}
