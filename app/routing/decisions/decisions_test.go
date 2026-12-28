package decisions_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func decision(domain string) *decisions.Decision {
	return decisions.Snapshot(&router.Context{TargetDomain: domain}, decisions.ByDefault, "direct", nil)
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
		if d.TargetDomain != "example.com" || d.OutboundTag != "direct" {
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
	if d := <-sub.C(); d.TargetDomain != "a.example" {
		t.Errorf("first delivered = %q, want a.example", d.TargetDomain)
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
	inbound := &session.Inbound{Tag: "socks", Source: net.TCPDestination(net.IPAddress([]byte{10, 0, 0, 1}), 1000)}
	outbound := &session.Outbound{Target: net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 443)}
	content := &session.Content{Attributes: map[string]string{":method": "GET"}}
	ctx := session.ContextWithInbound(context.Background(), inbound)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{outbound})
	ctx = session.ContextWithContent(ctx, content)
	conn := router.ContextFromSession(ctx)
	rule := &router.Route{Context: conn, OutboundTag: "proxy", OutboundGroupTags: []string{"balancer"}, RuleTag: "ads", RuleIndex: 3}

	d := decisions.Snapshot(conn, decisions.ByRule, "proxy", rule)
	conn.InboundTag, rule.OutboundTag = "changed", "direct"
	inbound.Source = net.TCPDestination(net.IPAddress([]byte{9, 9, 9, 9}), 9)
	outbound.Target = net.TCPDestination(net.DomainAddress("changed.example"), 9)
	content.Attributes[":method"] = "POST"
	rule.OutboundGroupTags[0] = "changed"

	if d.OutboundTag != "proxy" || d.InboundTag != "socks" || d.TargetPort != 443 {
		t.Errorf("snapshot followed the source: %+v", d.Route)
	}
	if ips := d.GetTargetIPs(); len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Errorf("target IPs = %v, want 1.2.3.4", ips)
	}
	if ips := d.GetSourceIPs(); len(ips) != 1 || ips[0].String() != "10.0.0.1" {
		t.Errorf("source IPs = %v, want 10.0.0.1", ips)
	}
	if d.Attributes[":method"] != "GET" || d.OutboundGroupTags[0] != "balancer" {
		t.Error("snapshot shares attributes or group tags with the source")
	}
	if d.RuleIndex != 3 || d.RuleTag != "ads" || d.Via != decisions.ByRule {
		t.Errorf("rule = %d %q via %v, want 3 \"ads\" ByRule", d.RuleIndex, d.RuleTag, d.Via)
	}
	if d.Time.IsZero() {
		t.Error("snapshot has no time")
	}
	if got := decisions.Snapshot(conn, decisions.ByDefault, "direct", nil).RuleIndex; got != -1 {
		t.Errorf("rule index without a matched rule = %d, want -1", got)
	}
}

// noLookup is a DNS client that must not be asked.
type noLookup struct {
	dns.Client
	t *testing.T
}

func (c noLookup) LookupIP(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	c.t.Error("a snapshot queried DNS")
	return nil, 0, dns.ErrEmptyResponse
}

// With IPOnDemand the context of a route resolves the target when it is read.
func TestSnapshotDoesNotResolveTheTarget(t *testing.T) {
	conn := router.ContextWithDNSClient(&router.Context{InboundTag: "socks", TargetDomain: "example.com"}, noLookup{t: t})
	d := decisions.Snapshot(conn, decisions.ByRule, "proxy", &router.Route{Context: conn, RuleTag: "proxied", RuleIndex: 1})
	if d.TargetDomain != "example.com" || d.GetTargetIPs() != nil || d.OutboundTag != "proxy" {
		t.Errorf("snapshot = domain %q, ips %v, outbound %q", d.TargetDomain, d.GetTargetIPs(), d.OutboundTag)
	}
}
