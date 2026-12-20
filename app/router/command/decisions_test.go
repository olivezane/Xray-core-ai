package command_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	. "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type indexedRoute struct {
	routing.Route
	index int
}

func (r indexedRoute) GetRuleIndex() int { return r.index }

func dialRoutingService(t *testing.T, deps Deps) RoutingServiceClient {
	t.Helper()
	service, err := NewService(context.Background(), &Config{}, deps)
	if err != nil {
		t.Fatal(err)
	}
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	service.Register(server)
	go server.Serve(lis)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return NewRoutingServiceClient(conn)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSubscribeRoutingStatsStreamsTheDecisionFeed(t *testing.T) {
	feed := new(decisions.Feed)
	client := dialRoutingService(t, Deps{Router: new(router.Router), Decisions: feed})
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.SubscribeRoutingStats(ctx, &SubscribeRoutingStatsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the stream to subscribe", feed.Active)

	ruled := AsRoutingRoute(&RoutingContext{InboundTag: "socks", TargetDomain: "example.com", TargetPort: 443, OutboundTag: "proxy"})
	feed.Publish(decisions.Snapshot(ruled, decisions.ByRule, "proxy", indexedRoute{ruled, 2}))
	feed.Publish(decisions.Snapshot(AsRoutingRoute(&RoutingContext{TargetPort: 80}), decisions.ByDefault, "direct", nil))

	msg, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if msg.TargetDomain != "example.com" || msg.OutboundTag != "proxy" || msg.InboundTag != "socks" {
		t.Errorf("first message = %v", msg)
	}
	if msg.RuleIndex == nil || *msg.RuleIndex != 2 || msg.Via != "rule" {
		t.Errorf("first message rule = %v via %q, want 2 via \"rule\"", msg.RuleIndex, msg.Via)
	}
	msg, err = stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if msg.OutboundTag != "direct" || msg.RuleIndex != nil || msg.Via != "default" {
		t.Errorf("second message = outbound %q, rule %v, via %q", msg.OutboundTag, msg.RuleIndex, msg.Via)
	}

	cancel()
	waitFor(t, "the stream to unsubscribe", func() bool { return !feed.Active() })
}

func TestSubscribeRoutingStatsWithoutFeedIsNotEnabled(t *testing.T) {
	client := dialRoutingService(t, Deps{Router: new(router.Router)})
	stream, err := client.SubscribeRoutingStats(context.Background(), &SubscribeRoutingStatsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err == nil {
		t.Fatal("a stream without a decision feed delivered a message")
	}
}

func TestRuleFieldsStayEmptyWithoutRuleInformation(t *testing.T) {
	msg := AsProtobufMessage(nil)(AsRoutingRoute(&RoutingContext{OutboundTag: "out"}))
	if msg.RuleIndex != nil || msg.Via != "" || msg.RuleTag != "" {
		t.Errorf("rule fields = %v %q %q, want unset", msg.RuleIndex, msg.Via, msg.RuleTag)
	}
}

func TestTestRouteReportsTheMatchedRule(t *testing.T) {
	r := new(router.Router)
	rules, err := geodata.ParseDomainRules([]string{"full:second.example"}, geodata.Domain_Substr)
	if err != nil {
		t.Fatal(err)
	}
	other, err := geodata.ParseDomainRules([]string{"full:first.example"}, geodata.Domain_Substr)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Init(context.Background(), &router.Config{Rule: []*router.RoutingRule{
		{Domain: other, TargetTag: &router.RoutingRule_Tag{Tag: "a"}},
		{Domain: rules, TargetTag: &router.RoutingRule_Tag{Tag: "b"}, RuleTag: "second"},
	}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	client := dialRoutingService(t, Deps{Router: r})
	got, err := client.TestRoute(context.Background(), &TestRouteRequest{
		RoutingContext: &RoutingContext{TargetDomain: "second.example", TargetPort: 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.OutboundTag != "b" || got.RuleTag != "second" || got.RuleIndex == nil || *got.RuleIndex != 1 {
		t.Errorf("TestRoute = outbound %q, rule tag %q, rule index %v; want b, second, 1", got.OutboundTag, got.RuleTag, got.RuleIndex)
	}
}

func TestDroppedDecisionIsMarked(t *testing.T) {
	d := decisions.Snapshot(AsRoutingRoute(&RoutingContext{TargetPort: 80}), decisions.ByRule, "missing", nil)
	d.Dropped = true
	if msg := AsProtobufMessage(nil)(d); !msg.Dropped || msg.OutboundTag != "missing" {
		t.Errorf("message = dropped %v, outbound %q", msg.Dropped, msg.OutboundTag)
	}
	if msg := AsProtobufMessage([]string{"rule"})(d); !msg.Dropped {
		t.Error("the rule selector leaves out Dropped")
	}
}
