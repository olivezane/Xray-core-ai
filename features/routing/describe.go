package routing

import "errors"

// RuleInfo describes one routing rule of a running router.
//
// xray:api:beta
type RuleInfo struct {
	// Index is the position of the rule: rules are tried in this order.
	Index int `json:"index"`
	// RuleTag is the ruleTag the rule was configured with, if any.
	RuleTag string `json:"ruleTag,omitempty"`
	// OutboundTag is where a matching connection goes, when it is not a balancer.
	OutboundTag string `json:"outboundTag,omitempty"`
	// BalancerTag is the balancer a matching connection goes through, if any.
	BalancerTag string `json:"balancerTag,omitempty"`
	// Match is the condition of the rule in configuration spelling.
	Match string `json:"match,omitempty"`
}

// RuleDescriber is a router that can list its rules.
//
// xray:api:beta
type RuleDescriber interface {
	Rules() []RuleInfo
}

// BalancerInfo describes one balancer of a running router.
//
// xray:api:beta
type BalancerInfo struct {
	Tag      string `json:"tag"`
	Strategy string `json:"strategy"`
	// Selectors are the outbound tag prefixes the balancer was configured with.
	Selectors []string `json:"selectors"`
	// Members are the outbounds the selectors currently select.
	Members []string `json:"members"`
	// Principle are the members the strategy currently prefers, when the strategy
	// can tell (leastPing, leastLoad).
	Principle []string `json:"principle,omitempty"`
	Fallback  string   `json:"fallback,omitempty"`
	// Override is the outbound an operator pinned the balancer to, if any.
	Override string `json:"override,omitempty"`
}

// BalancerDescriber is a router that can list its balancers.
//
// xray:api:beta
type BalancerDescriber interface {
	Balancers() []BalancerInfo
}

// ErrNotRouterConfig is returned by a RuleEditor given settings of another kind.
var ErrNotRouterConfig = errors.New("not a router configuration")

// RuleEditor is a router whose rules and balancers can be replaced or extended
// with the built routing settings of a configuration.
//
// xray:api:beta
type RuleEditor interface {
	// ReplaceRules installs the rules and balancers of config: after the current
	// ones when shouldAppend is set, in their place otherwise.
	ReplaceRules(config any, shouldAppend bool) error
}
