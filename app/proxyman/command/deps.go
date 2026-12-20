package command

import (
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/core/configpb"
)

// Deps are what the handler service takes from the instance it runs in.
type Deps struct {
	// Inbound lists, finds and removes the instance's inbound handlers.
	Inbound *inbound.Manager
	// Outbound lists, finds and removes the instance's outbound handlers.
	Outbound outbound.Manager
	// AddInbound builds and adds an inbound handler for the instance.
	AddInbound func(*configpb.InboundHandlerConfig) error
	// AddOutbound builds and adds an outbound handler for the instance.
	AddOutbound func(*configpb.OutboundHandlerConfig) error
}
