package dispatcher

import (
	"bytes"
	"context"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

var _ routing.PreMatcher = (*DefaultDispatcher)(nil)

// PreMatch implements routing.PreMatcher. It goes the way of dispatch with what
// is known of a connection that is not open yet, and refuses it only if the
// connection would end in being blocked whatever it goes on to send. In every
// other case dispatch decides, which does all of it again.
func (d *DefaultDispatcher) PreMatch(ctx context.Context, destination net.Destination, payload []byte) (time.Duration, bool) {
	if session.GetForcedOutboundTagFromContext(ctx) != "" || !d.mayRefuse(ctx) {
		return 0, false
	}
	ctx, ob, content, err := prepareSession(ctx, destination)
	if err != nil {
		return 0, false
	}
	unknown := d.preSniff(ctx, destination, ob, content, payload)

	conn := router.ContextFromSession(ctx)
	var route *router.Route
	if d.router != nil {
		var certain bool
		if route, certain = d.router.PreMatch(conn, unknown); !certain {
			return 0, false
		}
	}
	var handler outbound.Handler
	if route != nil {
		handler = d.ohm.GetHandler(route.OutboundTag)
	} else {
		handler = d.ohm.GetDefaultHandler()
	}
	refuser, ok := handler.(outbound.Refuser)
	if !ok {
		return 0, false
	}
	target := ob.Target
	if unknown&router.UnknownTargetIP != 0 {
		target.Address = nil
	}
	delay, refused := refuser.Refuse(ctx, target)
	if !refused {
		return 0, false
	}

	via, routeDesc := decisions.ByDefault, describeRoute(decisions.ByDefault, "", -1)
	if route != nil {
		via, routeDesc = decisions.ByRule, describeRoute(decisions.ByRule, route.RuleTag, route.RuleIndex)
		route.Commit()
	}
	d.publishDecision(conn, via, handler.Tag(), route, false)
	logRoute(ctx, destination, conn.InboundTag, handler.Tag(), routeDesc)
	return delay, true
}

// mayRefuse reports whether any outbound refuses connections of the inbound of
// ctx. Mostly none does, and then connections do not wait for the rules.
func (d *DefaultDispatcher) mayRefuse(ctx context.Context) bool {
	name := ""
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		name = inbound.Name
	}
	for _, handler := range d.ohm.ListHandlers(ctx) {
		if refuser, ok := handler.(outbound.Refuser); ok && refuser.MayRefuse(name) {
			return true
		}
	}
	return false
}

// preSniff does to the session what sniffing is going to do to it, as far as
// that can be told from payload, the first packet of UDP, and returns what
// cannot be told.
func (d *DefaultDispatcher) preSniff(ctx context.Context, destination net.Destination, ob *session.Outbound, content *session.Content, payload []byte) router.Unknown {
	request := content.SniffingRequest
	if !request.Enabled {
		return 0
	}
	sniffer := NewSniffer(d.fdns)
	metaresult, metadataErr := sniffer.SniffMetadata(ctx)
	result, err, complete := metaresult, metadataErr, request.MetadataOnly
	if !complete && destination.Network == net.Network_UDP && len(payload) > 0 {
		// a copy: the sniffer of QUIC decrypts in place, and the packet is still to be sent on
		contentResult, contentErr := sniffer.Sniff(ctx, bytes.Clone(payload), destination.Network)
		if contentErr != common.ErrNoClue && contentErr != protocol.ErrProtoNeedMoreData {
			result, err = joinSniffed(metaresult, metadataErr, contentResult, contentErr)
			complete = true
		}
	}

	if complete {
		if err == nil {
			content.Protocol = result.Protocol()
			if d.shouldOverride(ctx, result, request, destination) {
				d.applySniffedDomain(ctx, result, request, ob, destination)
			}
		}
		return 0
	}
	if metadataErr == nil {
		// the domain is that of the fake IP, whatever the content is
		if d.shouldOverride(ctx, metaresult, request, destination) {
			d.applySniffedDomain(ctx, metaresult, request, ob, destination)
		}
		return router.UnknownContent
	}
	if len(request.OverrideDestinationForProtocol) == 0 ||
		request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		// no domain is taken, see shouldOverride
		return router.UnknownContent
	}
	if pool, ok := d.fdns.(dns.FakeDNSEngineRev0); request.RouteOnly && (!ok || !pool.IsIPInIPPool(destination.Address)) {
		return router.UnknownContent | router.UnknownDomain
	}
	return router.UnknownContent | router.UnknownDomain | router.UnknownTargetIP
}
