package router

import (
	"context"
	"maps"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
)

// Router selects an outbound handler for a request. Its zero value disables routing rules.
type Router struct {
	domainStrategy Config_DomainStrategy
	// routing holds the rules and balancers in effect. They are published
	// together, so a route never sees rules of one config and balancers of
	// another. It is nil while routing is not configured.
	routing atomic.Pointer[routingSnapshot]
	script  *scriptEngine
	dns     dns.Client

	ctx      context.Context
	ohm      outbound.Manager
	observer observatory.Observatory
	mu       sync.Mutex
}

// routingSnapshot is a set of rules and balancers. It is never changed once
// published: an update publishes a new one.
type routingSnapshot struct {
	rules     []*Rule
	balancers map[string]*Balancer
}

// Route is an implementation of routing.Route.
type Route struct {
	routing.Context
	outboundGroupTags []string
	outboundTag       string
	ruleTag           string
	ruleIndex         int
}

// Init initializes the Router.
func (r *Router) Init(ctx context.Context, config *Config, d dns.Client, ohm outbound.Manager, observer observatory.Observatory) error {
	r.domainStrategy = config.DomainStrategy
	r.dns = d
	r.ctx = ctx
	r.ohm = ohm
	r.observer = observer

	if config.Script != "" {
		script, err := newScriptEngine(config.Script)
		if err != nil {
			return errors.New("failed to prepare routing script").Base(err)
		}
		r.script = script
	}

	r.routing.Store(&routingSnapshot{balancers: map[string]*Balancer{}})
	return r.ReloadRules(config, false)
}

// PickRoute picks the route of a connection that is about to be sent. Besides
// deciding, it acts on the decision: it fires the webhook of the matched rule
// and moves balancing strategies that take turns, such as round robin, on to
// the next outbound.
func (r *Router) PickRoute(ctx routing.Context) (routing.Route, error) {
	return r.pickRoute(ctx, true)
}

// EvaluateRoute reports the route PickRoute would pick for ctx, for
// diagnostics, without acting on it: it fires no webhook and leaves balancing
// strategies where they are, so the next connection is routed as if it had not
// been called. For a balancer that picks at random, or a routing script, the
// outbound it reports is one possible pick, not a promise.
func (r *Router) EvaluateRoute(ctx routing.Context) (routing.Route, error) {
	return r.pickRoute(ctx, false)
}

// pickRoute picks the route of ctx, and acts on it when commit is set.
func (r *Router) pickRoute(ctx routing.Context, commit bool) (routing.Route, error) {
	if r.routing.Load() == nil {
		return nil, common.ErrNoClue
	}
	if r.script != nil {
		return r.script.pickRoute(ctx, commit)
	}

	originalCtx := ctx
	rule, ctx, index, err := r.pickRouteInternal(ctx)
	if err != nil {
		return nil, err
	}
	tag, err := rule.pickTag(commit)
	if err != nil {
		return nil, err
	}
	if commit && rule.Webhook != nil {
		rule.Webhook.Fire(originalCtx, tag)
	}
	return &Route{Context: ctx, outboundTag: tag, ruleTag: rule.RuleTag, ruleIndex: index}, nil
}

func (r *Router) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	if r.routing.Load() == nil {
		return common.ErrNoClue
	}
	inst, err := config.GetInstance()
	if err != nil {
		return err
	}
	if c, ok := inst.(*Config); ok {
		return r.ReloadRules(c, shouldAppend)
	}
	return errors.New("AddRule: config type error")
}

// ReloadRules replaces the rules and balancers with those of config, or adds
// them to the current ones when shouldAppend is set. The update is all or
// nothing: if any rule or balancer fails to build, the routing in effect is
// left as it was.
func (r *Router) ReloadRules(config *Config, shouldAppend bool) (err error) {
	if r.routing.Load() == nil {
		return common.ErrNoClue
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	old := r.routing.Load()
	oldRules := old.rules
	oldBalancers := old.balancers

	var newRules []*Rule
	// Webhooks of the rules built here, closed again if the update fails.
	var built []*Rule
	defer func() {
		if err != nil {
			closeWebhooks(built)
		}
	}()
	newBalancers := make(map[string]*Balancer)
	existTags := make(map[string]bool, len(oldRules)+len(config.Rule))
	if shouldAppend {
		newRules = append(newRules, oldRules...)
		maps.Copy(newBalancers, oldBalancers)
		for _, rule := range oldRules {
			existTags[rule.RuleTag] = true
		}
	}

	for _, rule := range config.BalancingRule {
		if _, found := newBalancers[rule.Tag]; found {
			return errors.New("duplicate balancer tag")
		}
		balancer, err := rule.Build(r.ctx, r.ohm, r.observer)
		if err != nil {
			return err
		}
		newBalancers[rule.Tag] = balancer
	}

	for _, rule := range config.Rule {
		cond, err := rule.BuildCondition()
		if err != nil {
			return err
		}
		rr := &Rule{
			Condition: cond,
			Tag:       rule.GetTag(),
			RuleTag:   rule.GetRuleTag(),
		}
		built = append(built, rr)
		if rr.RuleTag != "" && existTags[rr.RuleTag] {
			return errors.New("duplicate ruleTag ", rr.RuleTag)
		}
		existTags[rr.RuleTag] = true
		if wh := rule.GetWebhook(); wh != nil {
			notifier, err := NewWebhookNotifier(r.ctx, wh)
			if err != nil {
				return err
			}
			rr.Webhook = notifier
		}
		if btag := rule.GetBalancingTag(); len(btag) > 0 {
			brule, found := newBalancers[btag]
			if !found {
				return errors.New("balancer ", btag, " not found")
			}
			rr.Balancer = brule
		}
		newRules = append(newRules, rr)
	}

	r.routing.Store(&routingSnapshot{rules: newRules, balancers: newBalancers})
	if !shouldAppend {
		closeWebhooks(oldRules)
	}
	return nil
}

func (r *Router) RemoveRule(tag string) error {
	if r.routing.Load() == nil {
		return common.ErrNoClue
	}
	if tag == "" {
		return errors.New("empty tag name!")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	old := r.routing.Load()
	oldRules := old.rules
	newRules := make([]*Rule, 0, len(oldRules))
	var removed []*Rule
	for _, rule := range oldRules {
		if rule.RuleTag != tag {
			newRules = append(newRules, rule)
		} else {
			removed = append(removed, rule)
		}
	}
	r.routing.Store(&routingSnapshot{rules: newRules, balancers: old.balancers})
	closeWebhooks(removed)
	return nil
}

func (r *Router) ListRule() []routing.Route {
	snapshot := r.routing.Load()
	if snapshot == nil {
		return nil
	}
	rules := snapshot.rules
	ruleList := make([]routing.Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			outboundTag: rule.Tag,
			ruleTag:     rule.RuleTag,
			ruleIndex:   -1,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx routing.Context) (*Rule, routing.Context, int, error) {
	// SkipDNSResolve is set from DNS module.
	// the DOH remote server maybe a domain name,
	// this prevents cycle resolving dead loop
	skipDNSResolve := ctx.GetSkipDNSResolve()

	if r.domainStrategy == Config_IpOnDemand && !skipDNSResolve {
		ctx = contextWithDNSClient(r.ctx, ctx, r.dns)
	}

	rules := r.routing.Load().rules

	for i, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, i, nil
		}
	}

	if r.domainStrategy != Config_IpIfNonMatch || len(ctx.GetTargetDomain()) == 0 || skipDNSResolve {
		return nil, ctx, -1, common.ErrNoClue
	}

	ctx = contextWithDNSClient(r.ctx, ctx, r.dns)

	// Try applying rules again if we have IPs.
	for i, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, i, nil
		}
	}

	return nil, ctx, -1, common.ErrNoClue
}

// Start implements common.Runnable.
func (r *Router) Start() error {
	if r.script != nil {
		if err := r.script.start(r); err != nil {
			return errors.New("failed to initialize routing script").Base(err)
		}
	}
	return nil
}

// closeWebhooks closes all webhook notifiers in the given rule set.
func closeWebhooks(rules []*Rule) {
	for _, rule := range rules {
		if rule.Webhook != nil {
			rule.Webhook.Close()
		}
	}
}

// Close implements common.Closable.
func (r *Router) Close() error {
	if r.script != nil {
		r.script.close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if snapshot := r.routing.Load(); snapshot != nil {
		closeWebhooks(snapshot.rules)
	}
	return nil
}

// GetOutboundGroupTags implements routing.Route.
func (r *Route) GetOutboundGroupTags() []string {
	return r.outboundGroupTags
}

// GetOutboundTag implements routing.Route.
func (r *Route) GetOutboundTag() string {
	return r.outboundTag
}

func (r *Route) GetRuleTag() string {
	return r.ruleTag
}

// GetRuleIndex returns the index of the matched rule in the router's current
// rule list, or -1 when no rule matched.
func (r *Route) GetRuleIndex() int {
	return r.ruleIndex
}

// Enabled reports whether routing was configured.
func (r *Router) Enabled() bool {
	return r != nil && r.routing.Load() != nil
}
