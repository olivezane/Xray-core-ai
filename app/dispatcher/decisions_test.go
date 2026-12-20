package dispatcher

import (
	"context"
	"testing"
	"time"

	routingsession "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestDispatchPublishesDecisions(t *testing.T) {
	ip := net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 80)
	for _, tc := range []struct {
		name      string
		dest      net.Destination
		ctx       func(context.Context) context.Context
		via       decisions.Via
		outbound  string
		ruleIndex int
		domain    string
		dropped   bool
		noDefault bool
	}{
		{name: "rule", dest: net.TCPDestination(net.DomainAddress(routedDomain), 80), via: decisions.ByRule, outbound: "b", ruleIndex: 0, domain: routedDomain},
		{name: "rule to a missing outbound", dest: net.TCPDestination(net.DomainAddress(missingDomain), 80), via: decisions.ByRule, outbound: "missing", ruleIndex: 1, domain: missingDomain, dropped: true},
		{name: "default", dest: ip, via: decisions.ByDefault, outbound: "a", ruleIndex: -1},
		{name: "no default outbound", dest: ip, via: decisions.ByDefault, outbound: "", ruleIndex: -1, dropped: true, noDefault: true},
		{
			name:      "forced to a missing outbound",
			dest:      ip,
			ctx:       func(ctx context.Context) context.Context { return session.SetForcedOutboundTagToContext(ctx, "gone") },
			via:       decisions.ByForced,
			outbound:  "gone",
			ruleIndex: -1,
			dropped:   true,
		},
		{
			name:      "forced",
			dest:      net.TCPDestination(net.DomainAddress(routedDomain), 80),
			ctx:       func(ctx context.Context) context.Context { return session.SetForcedOutboundTagToContext(ctx, "a") },
			via:       decisions.ByForced,
			outbound:  "a",
			ruleIndex: -1,
			domain:    routedDomain,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDispatcherFixture(t)
			if tc.noDefault {
				delete(f.handlers, "a")
			}
			sub := f.decisions.Subscribe(4)
			defer sub.Close()
			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "socks"})
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			dispatchEntries["Dispatch"](t, f, ctx, tc.dest, []byte("hello"))
			select {
			case d := <-sub.C():
				if d.Via != tc.via || d.GetOutboundTag() != tc.outbound || d.RuleIndex != tc.ruleIndex {
					t.Errorf("decision = via %v, outbound %q, rule %d; want via %v, outbound %q, rule %d",
						d.Via, d.GetOutboundTag(), d.RuleIndex, tc.via, tc.outbound, tc.ruleIndex)
				}
				if d.Dropped != tc.dropped {
					t.Errorf("dropped = %v, want %v", d.Dropped, tc.dropped)
				}
				if d.GetInboundTag() != "socks" || d.GetTargetDomain() != tc.domain || d.GetTargetPort() != 80 {
					t.Errorf("decision context = inbound %q, domain %q, port %d", d.GetInboundTag(), d.GetTargetDomain(), d.GetTargetPort())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no decision published")
			}
		})
	}
}

func TestPublishDecisionWithoutWatchersDoesNotAllocate(t *testing.T) {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "socks"})
	link := routingsession.AsRoutingContext(session.ContextWithOutbounds(ctx, []*session.Outbound{{}}))
	for name, feed := range map[string]*decisions.Feed{"nil feed": nil, "no watcher": new(decisions.Feed)} {
		d := &DefaultDispatcher{feed: feed}
		if allocs := testing.AllocsPerRun(100, func() {
			d.publishDecision(link, decisions.ByDefault, "direct", nil, false)
		}); allocs != 0 {
			t.Errorf("%s: %v allocations per unwatched decision", name, allocs)
		}
	}
}
