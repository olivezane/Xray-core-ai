package api

import (
	"context"
	"encoding/json"
	"fmt"
	gonet "net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	routerService "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/main/commands/base"
)

var cmdWatch = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api watch [--server=127.0.0.1:8080] [-inbound tag] [-outbound tag] [-json] [domain or IP...]",
	Short:       "Watch routing decisions as they are made",
	Long: `
Print each routing decision of a running Xray as it is made: the inbound,
the outbound, the target, and why that outbound was chosen: which rule
matched ("rule #N", numbered like "xray lookup"), the routing script,
the default outbound when no rule matched, or a platform-forced outbound.

Run it, then reproduce the connection you want to understand. Stop with
Ctrl+C. The API must have "RoutingService" in its services.

Decisions are only sent while someone watches. A watcher that cannot keep
up misses decisions rather than slowing traffic down.

Arguments:

	domain or IP
		Show only decisions whose target domain or IP contains one of these
		(case-insensitive).

	-inbound <tag>
		Show only decisions for connections from this inbound.

	-outbound <tag>
		Show only decisions that chose this outbound.

	-json
		Print one JSON object per decision.

	-s, -server <server:port>
		The API server address. Default 127.0.0.1:8080

	-t, -timeout <seconds>
		Timeout in seconds for connecting to the API. Default 3

Example:

	{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 example.com
	{{.Exec}} {{.LongName}} -outbound block
`,
	Run: executeWatch,
}

func executeWatch(cmd *base.Command, args []string) {
	setSharedFlags(cmd)
	var filter decisionFilter
	cmd.Flag.StringVar(&filter.inbound, "inbound", "", "")
	cmd.Flag.StringVar(&filter.outbound, "outbound", "", "")
	cmd.Flag.Parse(args)
	filter.targets = cmd.Flag.Args()

	conn, _, closeConn := dialAPIServer()
	defer closeConn()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stream, err := routerService.NewRoutingServiceClient(conn).SubscribeRoutingStats(ctx, &routerService.SubscribeRoutingStatsRequest{})
	if err != nil {
		base.Fatalf("failed to watch routing decisions: %s", err)
	}
	for {
		msg, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			base.Fatalf("stopped watching routing decisions: %s", err)
		}
		if !filter.match(msg) {
			continue
		}
		line := ""
		if apiJSON {
			line = decisionJSON(time.Now(), msg)
		} else {
			line = formatDecision(time.Now(), msg)
		}
		_, err = fmt.Println(line)
		base.CheckWrite(err)
	}
}

// decisionFilter picks the decisions to show. Empty fields match anything.
type decisionFilter struct {
	inbound, outbound string
	targets           []string // substrings of the target domain or an IP
}

func (f decisionFilter) match(msg *routerService.RoutingContext) bool {
	if f.inbound != "" && msg.InboundTag != f.inbound {
		return false
	}
	if f.outbound != "" && msg.OutboundTag != f.outbound {
		return false
	}
	if len(f.targets) == 0 {
		return true
	}
	candidates := []string{strings.ToLower(msg.TargetDomain)}
	for _, ip := range msg.TargetIPs {
		candidates = append(candidates, gonet.IP(ip).String())
	}
	for _, target := range f.targets {
		target = strings.ToLower(target)
		for _, candidate := range candidates {
			if candidate != "" && strings.Contains(candidate, target) {
				return true
			}
		}
	}
	return false
}

// formatDecision renders a decision as one line:
//
//	12:00:05  tcp  socks -> proxy  example.com:443 (1.2.3.4)  rule #3 [ads]  tls
func formatDecision(at time.Time, msg *routerService.RoutingContext) string {
	fields := []string{
		at.Format("15:04:05"),
		strings.ToLower(msg.Network.String()),
		orDash(msg.InboundTag) + " -> " + orDash(msg.OutboundTag),
		decisionTarget(msg),
		decisionReason(msg),
	}
	if msg.Dropped {
		fields = append(fields, "dropped: no such outbound")
	}
	if msg.Protocol != "" {
		fields = append(fields, msg.Protocol)
	}
	if msg.User != "" {
		fields = append(fields, "user "+msg.User)
	}
	return strings.Join(fields, "  ")
}

func orDash(tag string) string {
	if tag == "" {
		return "-"
	}
	return tag
}

func decisionIPs(msg *routerService.RoutingContext) []string {
	ips := make([]string, 0, len(msg.TargetIPs))
	for _, ip := range msg.TargetIPs {
		ips = append(ips, gonet.IP(ip).String())
	}
	return ips
}

func decisionTarget(msg *routerService.RoutingContext) string {
	port := strconv.Itoa(int(msg.TargetPort))
	ips := decisionIPs(msg)
	switch {
	case msg.TargetDomain != "" && len(ips) > 0:
		return msg.TargetDomain + ":" + port + " (" + strings.Join(ips, ", ") + ")"
	case msg.TargetDomain != "":
		return msg.TargetDomain + ":" + port
	case len(ips) > 0:
		return gonet.JoinHostPort(ips[0], port)
	}
	return ":" + port
}

func decisionReason(msg *routerService.RoutingContext) string {
	switch msg.Via {
	case "default", "forced":
		return msg.Via
	}
	if msg.RuleIndex == nil {
		return "script"
	}
	reason := "rule #" + strconv.Itoa(int(*msg.RuleIndex))
	if msg.RuleTag != "" {
		reason += " [" + msg.RuleTag + "]"
	}
	return reason
}

// decisionJSON renders a decision as one JSON object on one line.
func decisionJSON(at time.Time, msg *routerService.RoutingContext) string {
	out := struct {
		Time     string   `json:"time"`
		Network  string   `json:"network"`
		Inbound  string   `json:"inbound,omitempty"`
		Outbound string   `json:"outbound"`
		Domain   string   `json:"domain,omitempty"`
		IPs      []string `json:"ips,omitempty"`
		Port     uint32   `json:"port"`
		Via      string   `json:"via,omitempty"`
		Rule     *int32   `json:"rule,omitempty"`
		RuleTag  string   `json:"ruleTag,omitempty"`
		Protocol string   `json:"protocol,omitempty"`
		User     string   `json:"user,omitempty"`
		Level    uint32   `json:"userLevel,omitempty"`
		Dropped  bool     `json:"dropped,omitempty"`
	}{
		Time:     at.Format(time.RFC3339Nano),
		Network:  strings.ToLower(msg.Network.String()),
		Inbound:  msg.InboundTag,
		Outbound: msg.OutboundTag,
		Domain:   msg.TargetDomain,
		IPs:      decisionIPs(msg),
		Port:     msg.TargetPort,
		Via:      msg.Via,
		Rule:     msg.RuleIndex,
		RuleTag:  msg.RuleTag,
		Protocol: msg.Protocol,
		User:     msg.User,
		Level:    msg.UserLevel,
		Dropped:  msg.Dropped,
	}
	if len(out.IPs) == 0 {
		out.IPs = nil
	}
	line, err := json.Marshal(out)
	if err != nil {
		base.Fatalf("failed to encode a decision: %s", err)
	}
	return string(line)
}
