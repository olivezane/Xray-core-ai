package command

import (
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing/decisions"
)

// Deps are what the routing service takes from the instance it runs in.
type Deps struct {
	// Router evaluates, lists and changes the instance's routing rules.
	Router *router.Router
	// Decisions, if set, are the instance's routing decisions, which
	// SubscribeRoutingStats streams.
	Decisions *decisions.Feed
}
