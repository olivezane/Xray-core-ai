package lua

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	glua "github.com/yuin/gopher-lua"
)

const maxIdleStates = 16

const (
	// DefaultMaxActive is how many states top-level calls may hold at once.
	DefaultMaxActive = 64
	// DefaultMaxNested is how many states nested calls may hold at once.
	DefaultMaxNested = 32
)

var (
	// ErrPoolClosed is returned by calls made after Close.
	ErrPoolClosed = errors.New("Lua pool is closed")
	// ErrPoolBusy is returned when a top-level call waited the pool timeout
	// without a state becoming free.
	ErrPoolBusy = errors.New("Lua pool is busy: all states are in use")
	// ErrNestedBudget is returned at once when a nested call finds the
	// nested budget used up. Nested calls never wait: the caller holds a
	// state, and waiting could deadlock on states held by the same chain.
	ErrNestedBudget = errors.New("Lua pool nested call budget exhausted")
)

// callKey marks a context derived from the context of a running Lua call.
type callKey struct{}

// InCall reports whether ctx belongs to code running inside a Lua call made
// through WithState, directly or through other calls it made.
func InCall(ctx context.Context) bool {
	return ctx != nil && ctx.Value(callKey{}) != nil
}

// PropagateCall returns dst marked as inside a Lua call if src is. Use it
// where a context is rebuilt rather than derived, so that a pool reached
// from there still recognizes the call as nested.
func PropagateCall(dst, src context.Context) context.Context {
	if dst == nil || InCall(dst) || !InCall(src) {
		return dst
	}
	return context.WithValue(dst, callKey{}, true)
}

// PoolOption configures a Pool.
type PoolOption func(*Pool)

// WithMaxActive sets how many states top-level calls may hold at once.
func WithMaxActive(n int) PoolOption {
	return func(p *Pool) { p.maxActive = n }
}

// WithMaxNested sets how many states nested calls may hold at once.
func WithMaxNested(n int) PoolOption {
	return func(p *Pool) { p.maxNested = n }
}

// PoolStats counts a pool's borrowed states and the calls it turned away.
type PoolStats struct {
	Active, Nested, Waiting int
	// Busy counts top-level calls that gave up waiting; NestedRejected
	// counts nested calls refused because the nested budget was used up.
	Busy, NestedRejected uint64
}

// Pool lends each state to one caller at a time. It keeps up to
// maxIdleStates idle states until Close. Top-level calls hold at most
// maxActive states and wait, up to the pool timeout, for one to free up.
// Calls made from inside a running Lua call (see InCall) hold at most
// maxNested states from a budget of their own, and fail at once with
// ErrNestedBudget instead of waiting. Acquire/Release callers decide
// reusability; WithState uses its callback's error.
type Pool struct {
	ctx     context.Context
	cancel  context.CancelFunc
	timeout time.Duration

	factory LStateFactory
	idle    []*glua.LState
	top     int

	maxActive, maxNested int

	mu       sync.Mutex
	active   sync.WaitGroup
	closed   bool
	borrowed map[*glua.LState]bool // state -> borrowed by a nested call
	nActive  int
	nNested  int
	waiting  int
	freed    chan struct{} // closed and replaced whenever a top-level slot frees

	busy, nestedRejected atomic.Uint64
}

// NewPool tests the factory by creating one state during initialization.
func NewPool(ctx context.Context, timeout time.Duration, factory LStateFactory, opts ...PoolOption) (*Pool, error) {
	if timeout <= 0 {
		return nil, errors.New("Lua pool timeout must be positive")
	}
	p := &Pool{timeout: timeout, factory: factory, maxActive: DefaultMaxActive, maxNested: DefaultMaxNested}
	for _, opt := range opts {
		opt(p)
	}
	if p.maxActive <= 0 || p.maxNested < 0 {
		return nil, errors.New("Lua pool budgets must be positive")
	}

	poolCtx, cancel := context.WithCancel(ctx)

	state, err := factory(poolCtx)
	if err != nil {
		cancel()
		return nil, err
	}

	p.ctx, p.cancel = poolCtx, cancel
	p.idle, p.top = []*glua.LState{state}, state.GetTop()
	p.borrowed = make(map[*glua.LState]bool)
	p.freed = make(chan struct{})
	return p, nil
}

// Context returns the pool context, which Close cancels. Calls that have no
// caller context of their own should derive theirs from it.
func (p *Pool) Context() context.Context {
	return p.ctx
}

// Stats returns the pool's current usage and overload counters.
func (p *Pool) Stats() PoolStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PoolStats{
		Active: p.nActive, Nested: p.nNested, Waiting: p.waiting,
		Busy: p.busy.Load(), NestedRejected: p.nestedRejected.Load(),
	}
}

// Acquire returns an initialized exclusive state, creating one if none is
// idle. ctx is passed to the factory for state creation; nil uses the pool
// context. A ctx inside a Lua call (see InCall) draws on the nested budget.
func (p *Pool) Acquire(ctx context.Context) (*glua.LState, error) {
	if ctx == nil {
		ctx = p.ctx
	}
	nested := InCall(ctx)

	p.mu.Lock()
	var timer *time.Timer
	for {
		if p.closed {
			p.mu.Unlock()
			return nil, ErrPoolClosed
		}
		if err := p.ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if nested {
			if p.nNested < p.maxNested {
				p.nNested++
				break
			}
			p.mu.Unlock()
			p.nestedRejected.Add(1)
			return nil, ErrNestedBudget
		}
		if p.nActive < p.maxActive {
			p.nActive++
			break
		}

		// Wait for a top-level slot, the caller, Close or the timeout.
		if timer == nil {
			timer = time.NewTimer(p.timeout)
			defer timer.Stop()
		}
		freed := p.freed
		p.waiting++
		p.mu.Unlock()
		var err error
		select {
		case <-freed:
		case <-ctx.Done():
			// Without a context of its own the caller waits on the pool
			// context, so this case and the next fire together on Close.
			if p.ctx.Err() != nil {
				err = ErrPoolClosed
			} else {
				err = ctx.Err()
			}
		case <-p.ctx.Done():
			err = ErrPoolClosed
		case <-timer.C:
			p.busy.Add(1)
			err = ErrPoolBusy
		}
		p.mu.Lock()
		p.waiting--
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
	}

	p.active.Add(1)

	if n := len(p.idle); n != 0 {
		state := p.idle[n-1]
		p.idle[n-1] = nil
		p.idle = p.idle[:n-1]
		p.borrowed[state] = nested
		p.mu.Unlock()
		return state, nil
	}
	p.mu.Unlock()

	state, err := p.factory(ctx)
	if err != nil {
		p.mu.Lock()
		p.releaseSlotLocked(nested)
		p.mu.Unlock()
		p.active.Done()
		return nil, err
	}
	p.mu.Lock()
	p.borrowed[state] = nested
	p.mu.Unlock()
	return state, nil
}

// releaseSlotLocked returns a budget slot and wakes waiters for a top-level one.
func (p *Pool) releaseSlotLocked(nested bool) {
	if nested {
		p.nNested--
		return
	}
	p.nActive--
	close(p.freed)
	p.freed = make(chan struct{})
}

// WithState runs work on an exclusive state and releases it afterward.
// Nil ctx and zero timeout use pool defaults. The timeout starts after
// acquisition. The state's context is marked as inside a Lua call, so pools
// reached from work through it count as nested.
func (p *Pool) WithState(ctx context.Context, timeout time.Duration, work func(*glua.LState) error) error {
	state, err := p.Acquire(ctx)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = p.ctx
	}
	if timeout == 0 {
		timeout = p.timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	if !InCall(ctx) {
		ctx = context.WithValue(ctx, callKey{}, true)
	}
	state.SetContext(ctx)
	reusable := false
	defer func() {
		cancel()
		p.Release(state, reusable)
	}()
	err = work(state)
	reusable = err == nil
	return err
}

// Release resets a state for reuse or closes it.
func (p *Pool) Release(state *glua.LState, reusable bool) {
	if reusable {
		state.RemoveContext()
		state.SetTop(p.top)
	}

	p.mu.Lock()
	nested, ok := p.borrowed[state]
	if !ok {
		p.mu.Unlock()
		panic("lua: Release of a state the pool did not lend")
	}
	delete(p.borrowed, state)
	if reusable && !p.closed && p.ctx.Err() == nil && len(p.idle) < maxIdleStates {
		p.idle = append(p.idle, state)
	} else {
		reusable = false
	}
	p.releaseSlotLocked(nested)
	p.mu.Unlock()

	if !reusable {
		state.Close()
	}

	p.active.Done()
}

// Close cancels the pool context, closes idle states, and waits for borrowed states.
func (p *Pool) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.cancel()
		for _, state := range p.idle {
			state.Close()
		}
		p.idle = nil
	}
	p.mu.Unlock()

	p.active.Wait()
}
