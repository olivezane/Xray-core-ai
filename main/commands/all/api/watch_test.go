package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	routerService "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/net"
)

var watchTime = time.Date(2026, 12, 20, 12, 0, 5, 0, time.Local)

func ruleIndex(i int32) *int32 { return &i }

func TestFormatDecision(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  *routerService.RoutingContext
		want string
	}{
		{
			name: "rule with tag, sniffed domain and IP",
			msg: &routerService.RoutingContext{
				Network: net.Network_TCP, InboundTag: "socks", OutboundTag: "proxy",
				TargetDomain: "example.com", TargetIPs: [][]byte{{1, 2, 3, 4}}, TargetPort: 443,
				RuleTag: "ads", RuleIndex: ruleIndex(3), Via: "rule", Protocol: "tls",
			},
			want: "12:00:05  tcp  socks -> proxy  example.com:443 (1.2.3.4)  rule #3 [ads]  tls",
		},
		{
			name: "default outbound for an IP",
			msg: &routerService.RoutingContext{
				Network: net.Network_UDP, InboundTag: "dns-in", OutboundTag: "direct",
				TargetIPs: [][]byte{{8, 8, 8, 8}}, TargetPort: 53, Via: "default",
			},
			want: "12:00:05  udp  dns-in -> direct  8.8.8.8:53  default",
		},
		{
			name: "forced, no inbound tag, with user",
			msg: &routerService.RoutingContext{
				Network: net.Network_TCP, OutboundTag: "a", TargetDomain: "example.com", TargetPort: 80,
				Via: "forced", User: "alice@example.com",
			},
			want: "12:00:05  tcp  - -> a  example.com:80  forced  user alice@example.com",
		},
		{
			name: "rule to a missing outbound",
			msg: &routerService.RoutingContext{
				Network: net.Network_TCP, InboundTag: "in", OutboundTag: "gone", TargetDomain: "example.com", TargetPort: 443,
				RuleIndex: ruleIndex(1), Via: "rule", Dropped: true,
			},
			want: "12:00:05  tcp  in -> gone  example.com:443  rule #1  dropped: no such outbound",
		},
		{
			name: "no default outbound",
			msg: &routerService.RoutingContext{
				Network: net.Network_TCP, InboundTag: "in", TargetIPs: [][]byte{{1, 2, 3, 4}}, TargetPort: 80,
				Via: "default", Dropped: true,
			},
			want: "12:00:05  tcp  in -> -  1.2.3.4:80  default  dropped: no such outbound",
		},
		{
			name: "routing script",
			msg: &routerService.RoutingContext{
				Network: net.Network_TCP, InboundTag: "in", OutboundTag: "b", TargetDomain: "example.com", TargetPort: 443, Via: "rule",
			},
			want: "12:00:05  tcp  in -> b  example.com:443  script",
		},
		{
			name: "IPv6 target",
			msg: &routerService.RoutingContext{
				Network: net.Network_TCP, InboundTag: "in", OutboundTag: "b",
				TargetIPs: [][]byte{net.ParseIP("2001:db8::1")}, TargetPort: 443, Via: "default",
			},
			want: "12:00:05  tcp  in -> b  [2001:db8::1]:443  default",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatDecision(watchTime, tc.msg); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestDecisionFilter(t *testing.T) {
	msg := &routerService.RoutingContext{
		InboundTag: "socks", OutboundTag: "proxy", TargetDomain: "www.example.com",
		TargetIPs: [][]byte{{1, 2, 3, 4}},
	}
	for _, tc := range []struct {
		filter decisionFilter
		want   bool
	}{
		{decisionFilter{}, true},
		{decisionFilter{targets: []string{"example"}}, true},
		{decisionFilter{targets: []string{"EXAMPLE.com"}}, true},
		{decisionFilter{targets: []string{"1.2.3"}}, true},
		{decisionFilter{targets: []string{"other", "example"}}, true},
		{decisionFilter{targets: []string{"other"}}, false},
		{decisionFilter{inbound: "socks"}, true},
		{decisionFilter{inbound: "sock"}, false},
		{decisionFilter{outbound: "direct"}, false},
		{decisionFilter{inbound: "socks", outbound: "proxy", targets: []string{"example"}}, true},
	} {
		if got := tc.filter.match(msg); got != tc.want {
			t.Errorf("%+v.match = %v, want %v", tc.filter, got, tc.want)
		}
	}
}

func TestDecisionJSONIsOneReadableLine(t *testing.T) {
	line := decisionJSON(watchTime, &routerService.RoutingContext{
		Network: net.Network_TCP, InboundTag: "socks", OutboundTag: "proxy",
		TargetDomain: "example.com", TargetIPs: [][]byte{{1, 2, 3, 4}}, TargetPort: 443,
		RuleTag: "ads", RuleIndex: ruleIndex(0), Via: "rule", UserLevel: 42,
	})
	if strings.Contains(line, "\n") {
		t.Fatalf("not one line: %q", line)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatal(err)
	}
	if got["domain"] != "example.com" || got["ips"].([]any)[0] != "1.2.3.4" || got["rule"] != float64(0) ||
		got["via"] != "rule" || got["outbound"] != "proxy" || got["network"] != "tcp" || got["port"] != float64(443) || got["userLevel"] != float64(42) {
		t.Errorf("decoded = %v", got)
	}
	var dropped map[string]any
	json.Unmarshal([]byte(decisionJSON(watchTime, &routerService.RoutingContext{Via: "rule", Dropped: true})), &dropped)
	if dropped["dropped"] != true {
		t.Errorf("a dropped decision decodes as %v", dropped)
	}
	var noRule map[string]any
	json.Unmarshal([]byte(decisionJSON(watchTime, &routerService.RoutingContext{Via: "default"})), &noRule)
	if _, ok := noRule["rule"]; ok {
		t.Error("a decision without a rule has a rule field")
	}
}
