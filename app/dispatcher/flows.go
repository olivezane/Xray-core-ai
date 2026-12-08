package dispatcher

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
)

// flowTable is the routing.FlowTracker of the dispatcher. It is off until
// TrackFlows is called, so an instance without the HTTP API pays one atomic load
// per request for it.
type flowTable struct {
	enabled  atomic.Bool
	nextID   atomic.Uint64
	upload   atomic.Int64
	download atomic.Int64

	mu    sync.Mutex
	flows map[uint64]*flow
}

type flow struct {
	table *flowTable
	id    uint64
	start time.Time

	// Set once at registration and read-only afterwards.
	inbound string
	source  net.Destination
	user    string
	target  net.Destination

	upload   atomic.Int64
	download atomic.Int64

	mu        sync.Mutex
	domain    string
	protocol  string
	outbound  string
	rule      string
	ruleIndex int
	balancer  string
	// interrupt breaks the links of the flow; set once they exist.
	interrupt func()

	// cancel releases the context the flow is routed with.
	cancel context.CancelFunc
}

// begin registers a flow for a request to destination, or returns nil while
// tracking is off. The returned context is the one to route the request with:
// ending the flow cancels it.
func (t *flowTable) begin(ctx context.Context, destination net.Destination) (*flow, context.Context) {
	if !t.enabled.Load() {
		return nil, ctx
	}
	f := &flow{
		table:     t,
		id:        t.nextID.Add(1),
		start:     time.Now(),
		target:    destination,
		ruleIndex: -1,
	}
	if in := session.InboundFromContext(ctx); in != nil {
		f.inbound = in.Tag
		f.source = in.Source
		if in.User != nil {
			f.user = in.User.Email
		}
	}
	ctx, f.cancel = context.WithCancel(ctx)

	t.mu.Lock()
	if t.flows == nil {
		t.flows = make(map[uint64]*flow, 64)
	}
	t.flows[f.id] = f
	t.mu.Unlock()
	return f, ctx
}

// interruptWith sets what breaks the links of the flow when it is closed.
func (f *flow) interruptWith(links ...any) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.interrupt = func() {
		for _, l := range links {
			common.Interrupt(l)
		}
	}
	f.mu.Unlock()
}

// close ends the flow on request: the outbound sees its context canceled and
// both sides see their links broken, so each unwinds as on a network error.
func (f *flow) close() {
	f.cancel()
	f.mu.Lock()
	interrupt := f.interrupt
	f.mu.Unlock()
	if interrupt != nil {
		interrupt()
	}
}

// end forgets a flow that finished by itself, and releases its context.
func (f *flow) end() {
	if f == nil {
		return
	}
	f.table.mu.Lock()
	delete(f.table.flows, f.id)
	f.table.mu.Unlock()
	f.cancel()
}

func (f *flow) sniffed(domain, protocol string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.domain, f.protocol = domain, protocol
	f.mu.Unlock()
}

func (f *flow) routed(outboundTag string, route routing.Route) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outbound = outboundTag
	if route == nil {
		return
	}
	f.rule = route.GetRuleTag()
	if r, ok := route.(interface{ GetRuleIndex() int }); ok {
		f.ruleIndex = r.GetRuleIndex()
	}
	if r, ok := route.(interface{ GetBalancerTag() string }); ok {
		f.balancer = r.GetBalancerTag()
	}
}

func (f *flow) snapshot() routing.Flow {
	f.mu.Lock()
	defer f.mu.Unlock()
	return routing.Flow{
		ID:        f.id,
		Start:     f.start,
		Inbound:   f.inbound,
		Source:    f.source,
		User:      f.user,
		Target:    f.target,
		Domain:    f.domain,
		Protocol:  f.protocol,
		Outbound:  f.outbound,
		Rule:      f.rule,
		RuleIndex: f.ruleIndex,
		Balancer:  f.balancer,
		Upload:    f.upload.Load(),
		Download:  f.download.Load(),
	}
}

// flowCounter counts one direction of a flow, and the table's total with it. It
// is a stats.Counter so that the writers and readers that count user traffic
// count flows the same way.
type flowCounter struct {
	flow  *atomic.Int64
	total *atomic.Int64
}

func (c flowCounter) Value() int64 { return c.flow.Load() }
func (c flowCounter) Set(v int64) int64 {
	return c.flow.Swap(v)
}

func (c flowCounter) Add(n int64) int64 {
	c.total.Add(n)
	return c.flow.Add(n) - n
}

func (f *flow) uploadCounter() stats.Counter {
	return flowCounter{flow: &f.upload, total: &f.table.upload}
}

func (f *flow) downloadCounter() stats.Counter {
	return flowCounter{flow: &f.download, total: &f.table.download}
}

// bothCounters counts into two counters, for a reader that takes only one.
type bothCounters struct{ a, b stats.Counter }

func (c bothCounters) Value() int64      { return c.a.Value() }
func (c bothCounters) Set(v int64) int64 { c.b.Set(v); return c.a.Set(v) }
func (c bothCounters) Add(n int64) int64 { c.b.Add(n); return c.a.Add(n) }

func joinCounters(a, b stats.Counter) stats.Counter {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	default:
		return bothCounters{a: a, b: b}
	}
}

// TrackFlows implements routing.FlowTracker.
func (d *DefaultDispatcher) TrackFlows() {
	d.flows.enabled.Store(true)
}

// Flows implements routing.FlowTracker.
func (d *DefaultDispatcher) Flows() []routing.Flow {
	t := &d.flows
	t.mu.Lock()
	out := make([]routing.Flow, 0, len(t.flows))
	for _, f := range t.flows {
		out = append(out, f.snapshot())
	}
	t.mu.Unlock()
	slices.SortFunc(out, func(a, b routing.Flow) int { return cmp.Compare(a.ID, b.ID) })

	return out
}

// CloseFlows implements routing.FlowTracker.
func (d *DefaultDispatcher) CloseFlows(match func(*routing.Flow) bool) int {
	t := &d.flows
	t.mu.Lock()
	targets := make([]*flow, 0, len(t.flows))
	for _, f := range t.flows {
		if match == nil {
			targets = append(targets, f)
			continue
		}
		s := f.snapshot()
		if match(&s) {
			targets = append(targets, f)
		}
	}
	t.mu.Unlock()

	for _, f := range targets {
		f.close()
	}
	return len(targets)
}

// FlowTotals implements routing.FlowTracker.
func (d *DefaultDispatcher) FlowTotals() (upload, download int64) {
	return d.flows.upload.Load(), d.flows.download.Load()
}

var _ routing.FlowTracker = (*DefaultDispatcher)(nil)
