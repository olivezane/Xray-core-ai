package router

import (
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
)

// Describe renders a routing rule as space-separated key=value pairs, in the
// spelling a configuration uses (domain:..., geoip:..., ports as 80,1000-2000), so
// that what `xray lookup` and the HTTP API print can be pasted back into a config.
func (rr *RoutingRule) Describe() string {
	var kv []string
	add := func(k, v string) {
		if v != "" {
			kv = append(kv, k+"="+v)
		}
	}
	add("outbound", rr.GetTag())
	add("balancer", rr.GetBalancingTag())
	add("domain", describeAll(rr.Domain, geodata.FormatDomainRule))
	add("ip", describeAll(rr.Ip, geodata.FormatIPRule))
	add("sourceIp", describeAll(rr.SourceIp, geodata.FormatIPRule))
	add("localIp", describeAll(rr.LocalIp, geodata.FormatIPRule))
	add("port", describePortList(rr.PortList))
	add("sourcePort", describePortList(rr.SourcePortList))
	add("localPort", describePortList(rr.LocalPortList))
	add("vlessRoute", describePortList(rr.VlessRouteList))
	add("network", describeAll(rr.Networks, func(n net.Network) string { return strings.ToLower(n.String()) }))
	add("inboundTag", strings.Join(rr.InboundTag, ","))
	add("protocol", strings.Join(rr.Protocol, ","))
	add("user", strings.Join(rr.UserEmail, ","))
	add("process", strings.Join(rr.Process, ","))
	add("localOS", strings.Join(rr.LocalOs, ","))
	if rr.GetWebhook() != nil {
		kv = append(kv, "webhook")
	}
	if attrs := rr.Attributes; len(attrs) > 0 {
		pairs := make([]string, 0, len(attrs))
		for k, v := range attrs {
			pairs = append(pairs, k+"="+v)
		}
		slices.Sort(pairs)
		add("attrs", strings.Join(pairs, ";"))
	}
	return strings.Join(kv, " ")
}

func describeAll[T any](items []T, format func(T) string) string {
	ss := make([]string, len(items))
	for i, item := range items {
		ss[i] = format(item)
	}
	return strings.Join(ss, ",")
}

func describePortList(l *net.PortList) string {
	ss := make([]string, 0, len(l.GetRange()))
	for _, r := range l.GetRange() {
		if r.GetFrom() == r.GetTo() {
			ss = append(ss, strconv.Itoa(int(r.GetFrom())))
		} else {
			ss = append(ss, strconv.Itoa(int(r.GetFrom()))+"-"+strconv.Itoa(int(r.GetTo())))
		}
	}
	return strings.Join(ss, ",")
}

// Rules implements routing.RuleDescriber: the rules in the order they are tried.
func (r *Router) Rules() []routing.RuleInfo {
	rules := *r.rules.Load()
	out := make([]routing.RuleInfo, 0, len(rules))
	for i, rule := range rules {
		info := routing.RuleInfo{
			Index:       i,
			RuleTag:     rule.RuleTag,
			OutboundTag: rule.Tag,
			BalancerTag: rule.BalancerTag,
		}
		if rule.Source != nil {
			info.Match = rule.Source.Describe()
		}
		out = append(out, info)
	}
	return out
}

// Balancers implements routing.BalancerDescriber, sorted by tag.
func (r *Router) Balancers() []routing.BalancerInfo {
	balancers := *r.balancers.Load()
	out := make([]routing.BalancerInfo, 0, len(balancers))
	for tag, b := range balancers {
		info := routing.BalancerInfo{
			Tag:       tag,
			Strategy:  b.strategyName,
			Selectors: slices.Clone(b.selectors),
			Fallback:  b.fallbackTag,
			Override:  b.override.Get(),
		}
		info.Members, _ = b.SelectOutbounds()
		if s, ok := b.strategy.(BalancingPrincipleTarget); ok && len(info.Members) > 0 {
			info.Principle = s.GetPrincipleTarget(info.Members)
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b routing.BalancerInfo) int { return strings.Compare(a.Tag, b.Tag) })
	return out
}

// ReplaceRules implements routing.RuleEditor.
func (r *Router) ReplaceRules(config any, shouldAppend bool) error {
	c, ok := config.(*Config)
	if !ok {
		return routing.ErrNotRouterConfig
	}
	return r.ReloadRules(c, shouldAppend)
}

var (
	_ routing.RuleDescriber     = (*Router)(nil)
	_ routing.BalancerDescriber = (*Router)(nil)
	_ routing.RuleEditor        = (*Router)(nil)
)
