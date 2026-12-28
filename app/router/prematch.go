package router

// Unknown is what of a Context cannot be told yet, because the connection has
// not sent what tells it.
type Unknown uint8

const (
	// UnknownDomain: a domain may take the place of TargetDomain.
	UnknownDomain Unknown = 1 << iota
	// UnknownTargetIP: the target may not stay the address that it is.
	UnknownTargetIP
	// UnknownContent: Protocol and Attributes may be set.
	UnknownContent
)

// PreMatch finds the rule that ctx is going to match whatever unknown turns out
// to be: rules are gone through in their order, as far as they are certain to
// match or not to. The route is nil if no rule is going to match. ok is false
// if that cannot be told.
//
// It asks nobody and changes nothing. So nothing can be told where that takes a
// domain to be resolved, a balancer to pick, or the routing script to run. Act
// on the route with Route.Commit if the connection ends with it.
func (r *Router) PreMatch(ctx *Context, unknown Unknown) (route *Route, ok bool) {
	routing := r.routing.Load()
	if routing == nil {
		return nil, true
	}
	if r.script != nil {
		return nil, false
	}

	// the same passes as those of pickRouteInternal
	resolves := !ctx.SkipDNSResolve && (ctx.TargetDomain != "" || unknown&UnknownDomain != 0)
	if resolves && r.domainStrategy == Config_IpOnDemand {
		unknown |= UnknownTargetIP
	}
	route, ok = routing.preMatch(ctx, unknown)
	if route == nil && ok && resolves && r.domainStrategy == Config_IpIfNonMatch {
		return routing.preMatch(ctx, unknown|UnknownTargetIP)
	}
	return route, ok
}

func (s *routingSnapshot) preMatch(ctx *Context, unknown Unknown) (*Route, bool) {
	for i, rule := range s.rules {
		matched, certain := rule.preMatch(ctx, unknown)
		switch {
		case !certain:
			return nil, false
		case !matched:
			continue
		case rule.Balancer != nil:
			return nil, false
		}
		return &Route{Context: ctx, OutboundTag: rule.Tag, RuleTag: rule.RuleTag, RuleIndex: i, webhook: rule.Webhook}, true
	}
	return nil, true
}

// preMatch reports whether the rule matches, and whether that is certain. One
// condition that is certain not to apply is enough for the rule not to match.
func (r *Rule) preMatch(ctx *Context, unknown Unknown) (matched, certain bool) {
	conditions, ok := r.Condition.(*ConditionChan)
	if !ok {
		conditions = &ConditionChan{r.Condition}
	}
	certain = true
	for _, condition := range *conditions {
		if dependsOn(condition)&unknown != 0 {
			certain = false
		} else if !condition.Apply(ctx) {
			return false, true
		}
	}
	return certain, certain
}

// dependsOn returns what a condition goes by, of that which can be unknown.
func dependsOn(condition Condition) Unknown {
	switch c := condition.(type) {
	case *DomainMatcher:
		return UnknownDomain
	case *ProtocolMatcher, *AttributeMatcher:
		return UnknownContent
	case *IPMatcher:
		if c.asType == MatcherAsType_Target {
			return UnknownTargetIP
		}
		return 0
	case *PortMatcher, NetworkMatcher, *UserMatcher, *UserLevelMatcher, *InboundTagMatcher, *ProcessNameMatcher, *LocalOSMatcher:
		return 0
	}
	// a condition that is not known here may go by anything
	return UnknownDomain | UnknownTargetIP | UnknownContent
}

// Commit does what PickRoute does besides picking the route, for a route of
// PreMatch: it fires the webhook of the rule.
func (r *Route) Commit() {
	if r.webhook != nil {
		r.webhook.Fire(r.Context, r.OutboundTag)
	}
}
