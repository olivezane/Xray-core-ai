package decisions_test

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/common/net"
)

// fakeRoute is a routing.Route whose values the test can change after a
// snapshot was taken.
type fakeRoute struct {
	inbound, domain, protocol, user, outbound, ruleTag string
	targetIPs                                          []net.IP
	attrs                                              map[string]string
	groups                                             []string
}

func (r *fakeRoute) GetInboundTag() string            { return r.inbound }
func (r *fakeRoute) GetSourceIPs() []net.IP           { return nil }
func (r *fakeRoute) GetSourcePort() net.Port          { return 0 }
func (r *fakeRoute) GetTargetIPs() []net.IP           { return r.targetIPs }
func (r *fakeRoute) GetTargetPort() net.Port          { return 443 }
func (r *fakeRoute) GetLocalIPs() []net.IP            { return nil }
func (r *fakeRoute) GetLocalPort() net.Port           { return 0 }
func (r *fakeRoute) GetTargetDomain() string          { return r.domain }
func (r *fakeRoute) GetNetwork() net.Network          { return net.Network_TCP }
func (r *fakeRoute) GetProtocol() string              { return r.protocol }
func (r *fakeRoute) GetUser() string                  { return r.user }
func (r *fakeRoute) GetVlessRoute() net.Port          { return 0 }
func (r *fakeRoute) GetAttributes() map[string]string { return r.attrs }
func (r *fakeRoute) GetSkipDNSResolve() bool          { return false }
func (r *fakeRoute) GetOutboundGroupTags() []string   { return r.groups }
func (r *fakeRoute) GetOutboundTag() string           { return r.outbound }
func (r *fakeRoute) GetRuleTag() string               { return r.ruleTag }

type indexedRoute struct {
	*fakeRoute
	index int
}

func (r indexedRoute) GetRuleIndex() int { return r.index }

func decision(domain string) *decisions.Decision {
	return decisions.Snapshot(&fakeRoute{domain: domain, outbound: "direct"}, decisions.ByRule)
}

func TestFeedWithoutSubscribersIsInactive(t *testing.T) {
	var none *decisions.Feed
	if none.Active() {
		t.Error("a nil feed is active")
	}
	none.Publish(decision("example.com"))

	feed := new(decisions.Feed)
	if feed.Active() {
		t.Error("a feed without subscribers is active")
	}
	feed.Publish(decision("example.com"))
}

func TestSubscriberReceivesPublishedDecision(t *testing.T) {
	feed := new(decisions.Feed)
	sub := feed.Subscribe(4)
	defer sub.Close()
	if !feed.Active() {
		t.Fatal("a feed with a subscriber is not active")
	}
	feed.Publish(decision("example.com"))
	select {
	case d := <-sub.C():
		if d.GetTargetDomain() != "example.com" || d.GetOutboundTag() != "direct" {
			t.Fatalf("got %+v", d)
		}
	case <-time.After(time.Second):
		t.Fatal("no decision delivered")
	}
}

func TestSlowSubscriberDropsInsteadOfBlocking(t *testing.T) {
	feed := new(decisions.Feed)
	sub := feed.Subscribe(1)
	defer sub.Close()
	published := make(chan struct{})
	go func() {
		for _, domain := range []string{"a.example", "b.example", "c.example"} {
			feed.Publish(decision(domain))
		}
		close(published)
	}()
	select {
	case <-published:
	case <-time.After(time.Second):
		t.Fatal("Publish waited for a slow subscriber")
	}
	if got := sub.Dropped(); got != 2 {
		t.Errorf("dropped = %d, want 2", got)
	}
	if d := <-sub.C(); d.GetTargetDomain() != "a.example" {
		t.Errorf("first delivered = %q, want a.example", d.GetTargetDomain())
	}
}

func TestClosedSubscriptionStopsReceiving(t *testing.T) {
	feed := new(decisions.Feed)
	sub := feed.Subscribe(4)
	sub.Close()
	sub.Close()
	if feed.Active() {
		t.Error("a feed whose only subscriber closed is active")
	}
	feed.Publish(decision("example.com"))
	if _, ok := <-sub.C(); ok {
		t.Error("a closed subscription still delivers")
	}
}

func TestSnapshotKeepsValuesAfterSourceChanges(t *testing.T) {
	route := &fakeRoute{
		inbound: "socks", domain: "example.com", outbound: "proxy", ruleTag: "ads",
		targetIPs: []net.IP{net.ParseIP("1.2.3.4")}, attrs: map[string]string{":method": "GET"},
		groups: []string{"balancer"},
	}
	d := decisions.Snapshot(indexedRoute{route, 3}, decisions.ByRule)
	route.domain, route.outbound = "changed.example", "direct"
	route.targetIPs[0] = net.ParseIP("9.9.9.9")
	route.attrs[":method"] = "POST"
	route.groups[0] = "changed"

	if d.GetTargetDomain() != "example.com" || d.GetOutboundTag() != "proxy" || d.GetInboundTag() != "socks" {
		t.Errorf("snapshot followed the source: %+v", d)
	}
	if got := d.GetTargetIPs()[0].String(); got != "1.2.3.4" {
		t.Errorf("target IP = %s, want 1.2.3.4", got)
	}
	if d.GetAttributes()[":method"] != "GET" || d.GetOutboundGroupTags()[0] != "balancer" {
		t.Error("snapshot shares attributes or group tags with the source")
	}
	if d.RuleIndex != 3 || d.GetRuleTag() != "ads" || d.Via != decisions.ByRule {
		t.Errorf("rule = %d %q via %v, want 3 \"ads\" ByRule", d.RuleIndex, d.GetRuleTag(), d.Via)
	}
	if d.Time.IsZero() {
		t.Error("snapshot has no time")
	}
	if got := decisions.Snapshot(route, decisions.ByDefault).RuleIndex; got != -1 {
		t.Errorf("rule index without a matched rule = %d, want -1", got)
	}
}
