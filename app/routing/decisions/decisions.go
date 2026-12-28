// Package decisions carries the routing decisions an instance makes to
// whoever watches them, such as "xray api watch". Watching costs nothing
// while nobody subscribes, and a subscriber that falls behind loses
// decisions instead of slowing traffic down.
package decisions

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/router"
)

// Via says how the outbound of a decision was chosen.
type Via int

const (
	// ByRule: a routing rule (or the routing script) chose the outbound.
	ByRule Via = iota
	// ByDefault: no rule matched, the default outbound took the connection.
	ByDefault
	// ByForced: the platform forced the outbound before routing.
	ByForced
)

func (v Via) String() string {
	switch v {
	case ByRule:
		return "rule"
	case ByDefault:
		return "default"
	case ByForced:
		return "forced"
	}
	return "unknown"
}

// Decision is a copy of one routing decision, taken when it was made, so it
// can be read later from another goroutine.
type Decision struct {
	// Route is the connection and the outbound it was sent to, with the rule
	// that chose it, if one did.
	*router.Route
	Time time.Time
	Via  Via
	// Dropped tells that the chosen outbound does not exist (or there is no
	// default outbound), so the connection was closed.
	Dropped bool
}

// Snapshot copies a decision to send conn to outboundTag via v. The
// connection is read from conn only: the router's route may wrap it in a
// context that resolves the target on demand, and a watcher must not make
// the decision query DNS. rule, the route a rule or the script chose (nil
// otherwise), gives the rule tag, the rule index and the outbound group tags.
func Snapshot(conn *router.Context, v Via, outboundTag string, rule *router.Route) *Decision {
	route := &router.Route{Context: conn.Detach(), OutboundTag: outboundTag, RuleIndex: -1}
	if rule != nil {
		route.RuleTag, route.RuleIndex = rule.RuleTag, rule.RuleIndex
		route.OutboundGroupTags = slices.Clone(rule.OutboundGroupTags)
	}
	return &Decision{Route: route, Time: time.Now(), Via: v}
}

// Feed hands each published decision to every subscriber. The zero value is
// ready to use; a nil *Feed is inactive and ignores publishes.
type Feed struct {
	mu   sync.Mutex
	subs map[*Subscription]struct{}
	n    atomic.Int32
}

// Active reports whether anyone subscribes, so that publishers can skip
// taking a snapshot nobody reads.
func (f *Feed) Active() bool {
	return f != nil && f.n.Load() > 0
}

// Publish hands d to every subscriber that has room for it, and counts a
// drop for each one that has not. It never waits.
func (f *Feed) Publish(d *Decision) {
	if !f.Active() {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for sub := range f.subs {
		select {
		case sub.c <- d:
		default:
			sub.dropped.Add(1)
		}
	}
}

// Subscribe returns a subscription that buffers up to buffer decisions.
func (f *Feed) Subscribe(buffer int) *Subscription {
	sub := &Subscription{feed: f, c: make(chan *Decision, max(buffer, 1))}
	f.mu.Lock()
	if f.subs == nil {
		f.subs = make(map[*Subscription]struct{})
	}
	f.subs[sub] = struct{}{}
	f.n.Store(int32(len(f.subs)))
	f.mu.Unlock()
	return sub
}

// Subscription receives the decisions published after it was made.
type Subscription struct {
	feed    *Feed
	c       chan *Decision
	dropped atomic.Uint64
	once    sync.Once
}

// C delivers the decisions; it is closed by Close.
func (s *Subscription) C() <-chan *Decision { return s.c }

// Dropped counts the decisions lost because the buffer was full.
func (s *Subscription) Dropped() uint64 { return s.dropped.Load() }

// Close ends the subscription. It is safe to call more than once.
func (s *Subscription) Close() {
	s.once.Do(func() {
		f := s.feed
		f.mu.Lock()
		delete(f.subs, s)
		f.n.Store(int32(len(f.subs)))
		close(s.c)
		f.mu.Unlock()
	})
}
