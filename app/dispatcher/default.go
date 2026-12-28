package dispatcher

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

var errSniffingTimeout = errors.New("timeout on sniffing")

// Native readers own attempted-input accounting, timeout and interruption.
type nativeReader interface {
	buf.TimeoutReader
	common.Interruptible
	SetUplinkCounter(stats.Counter)
}

type cachedReader struct {
	sync.Mutex
	reader buf.TimeoutReader
	cache  buf.MultiBuffer
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if err != nil {
		return err
	}
	r.Lock()
	if !mb.IsEmpty() {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	return nil
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb
	}

	return nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.Unlock()
	common.Interrupt(r.reader)
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm    outbound.Manager
	router *router.Router
	policy *policy.Instance
	stats  *stats.Instance
	fdns   dns.FakeDNSEngine
	feed   *decisions.Feed
}

// Init initializes DefaultDispatcher. Routing decisions are published to
// feed, which may be nil.
func (d *DefaultDispatcher) Init(om outbound.Manager, router *router.Router, pm *policy.Instance, sm *stats.Instance, fakeDNS dns.FakeDNSEngine, feed *decisions.Feed) {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	d.fdns = fakeDNS
	d.feed = feed
}

// publishDecision hands the decision to send conn to outboundTag to its
// watchers, if there are any; rule is the route a rule chose, or nil, and
// dropped tells that no such outbound exists. It takes no snapshot and
// allocates nothing while nobody watches.
func (d *DefaultDispatcher) publishDecision(conn *router.Context, via decisions.Via, outboundTag string, rule *router.Route, dropped bool) {
	if d.feed.Active() {
		decision := decisions.Snapshot(conn, via, outboundTag, rule)
		decision.Dropped = dropped
		d.feed.Publish(decision)
	}
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

func (d *DefaultDispatcher) getLink(ctx context.Context) (*buf.Link, *buf.Link) {
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &buf.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &buf.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	// Both directions are counted as they are written: uplink into the
	// pipe the outbound reads, downlink into the pipe the inbound reads.
	uplink, downlink := userTraffic(ctx, d.policy, d.stats)
	if uplink != nil {
		inboundLink.Writer = &buf.SizeStatWriter{Counter: uplink, Writer: inboundLink.Writer}
	}
	if downlink != nil {
		outboundLink.Writer = &buf.SizeStatWriter{Counter: downlink, Writer: outboundLink.Writer}
	}

	return inboundLink, outboundLink
}

// userTraffic returns the traffic counters the policy of the session's user
// asks for, nil for those it does not, and starts tracking the user's IP
// if the policy counts online users. Both dispatch entries use it; each
// counts on its own kind of link.
func userTraffic(ctx context.Context, policyManager *policy.Instance, statsManager *stats.Instance) (uplink, downlink stats.Counter) {
	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}
	if user == nil || len(user.Email) == 0 {
		return nil, nil
	}

	p := policyManager.ForLevel(user.Level)
	if p.Stats.UserUplink {
		if c, _ := statsManager.GetOrRegisterCounter("user>>>" + user.Email + ">>>traffic>>>uplink"); c != nil {
			uplink = c
		}
	}
	if p.Stats.UserDownlink {
		if c, _ := statsManager.GetOrRegisterCounter("user>>>" + user.Email + ">>>traffic>>>downlink"); c != nil {
			downlink = c
		}
	}
	if p.Stats.UserOnline {
		trackOnlineIP(ctx, statsManager, user.Email, sessionInbound.Source.Address.String())
	}
	return uplink, downlink
}

// WrapLink prepares a link that a caller dispatches itself, counting the
// user's traffic on it: downlink as it is written, uplink as the outbound
// reads it.
func WrapLink(ctx context.Context, policyManager *policy.Instance, statsManager *stats.Instance, link *buf.Link) *buf.Link {
	uplinkCounter, downlinkCounter := userTraffic(ctx, policyManager, statsManager)
	if downlinkCounter != nil {
		link.Writer = &buf.SizeStatWriter{Counter: downlinkCounter, Writer: link.Writer}
	}

	if reader, ok := link.Reader.(nativeReader); ok {
		reader.SetUplinkCounter(uplinkCounter)
	} else {
		link.Reader = &buf.TimeoutWrapperReader{Reader: link.Reader, Counter: uplinkCounter}
	}
	return link
}

func trackOnlineIP(ctx context.Context, sm *stats.Instance, email, ip string) {
	name := "user>>>" + email + ">>>online"
	if om, _ := sm.GetOrRegisterOnlineMap(name); om != nil {
		om.AddIP(ip)
		context.AfterFunc(ctx, func() { om.RemoveIP(ip) })
	}
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

// prepareSession checks destination and makes sure ctx carries the outbound
// and content records that dispatching fills in.
func prepareSession(ctx context.Context, destination net.Destination) (context.Context, *session.Outbound, *session.Content, error) {
	if !destination.IsValid() {
		return ctx, nil, nil, errors.New("dispatcher: invalid destination ", destination)
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	return ctx, ob, content, nil
}

// Dispatch implements routing.Dispatcher. It returns the inbound end of a
// new link at once, and sniffs and routes the outbound end in the background.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*buf.Link, error) {
	ctx, ob, content, err := prepareSession(ctx, destination)
	if err != nil {
		return nil, err
	}
	inbound, outbound := d.getLink(ctx)
	go d.dispatch(ctx, outbound, destination, ob, content)
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher. It sniffs and routes the
// caller's link before it returns.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *buf.Link) error {
	ctx, ob, content, err := prepareSession(ctx, destination)
	if err != nil {
		return err
	}
	outbound = WrapLink(ctx, d.policy, d.stats, outbound)
	d.dispatch(ctx, outbound, destination, ob, content)
	return nil
}

// dispatch is what both entries share once the link exists: sniff if the
// inbound asked for it, apply what was sniffed, then route the link.
func (d *DefaultDispatcher) dispatch(ctx context.Context, link *buf.Link, destination net.Destination, ob *session.Outbound, content *session.Content) {
	request := content.SniffingRequest
	if request.Enabled {
		cReader := &cachedReader{reader: link.Reader.(buf.TimeoutReader)}
		link.Reader = cReader
		result, err := d.sniff(ctx, cReader, request.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
			if d.shouldOverride(ctx, result, request, destination) {
				destination = d.applySniffedDomain(ctx, result, request, ob, destination)
			}
		}
	}
	d.routedDispatch(ctx, link, destination)
}

// applySniffedDomain replaces the destination address with the sniffed
// domain. With routeOnly the domain is used for routing alone, unless the
// destination is a fake IP, which must be replaced for the connection to
// reach anything.
func (d *DefaultDispatcher) applySniffedDomain(ctx context.Context, result SniffResult, request session.SniffingRequest, ob *session.Outbound, destination net.Destination) net.Destination {
	domain := result.Domain()
	errors.LogInfo(ctx, "sniffed domain: ", domain)
	destination.Address = net.ParseAddress(domain)
	protocol := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocol = resComp.ProtocolForDomainResult()
	}
	isFakeIP := false
	if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
		isFakeIP = true
	}
	if request.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
		ob.RouteTarget = destination
	} else {
		ob.Target = destination
	}
	return destination
}

func (d *DefaultDispatcher) sniff(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	sniffer := NewSniffer(d.fdns)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	return joinSniffed(metaresult, metadataErr, contentResult, contentErr)
}

// joinSniffed is the result of sniffing from that of the metadata and that of the content.
func joinSniffed(metaresult SniffResult, metadataErr error, contentResult SniffResult, contentErr error) (SniffResult, error) {
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *buf.Link, destination net.Destination) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var handler outbound.Handler

	routingLink := router.ContextFromSession(ctx)
	inTag := routingLink.InboundTag
	// routeDesc says why handler was chosen, for the routing line and the
	// access log; empty until a route is picked.
	var routeDesc string
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		h := d.ohm.GetHandler(forcedOutboundTag)
		d.publishDecision(routingLink, decisions.ByForced, forcedOutboundTag, nil, h == nil)
		if h != nil {
			routeDesc = describeRoute(decisions.ByForced, "", -1)
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		if route, err := d.router.PickRoute(routingLink); err == nil {
			outTag := route.OutboundTag
			h := d.ohm.GetHandler(outTag)
			d.publishDecision(routingLink, decisions.ByRule, outTag, route, h == nil)
			if h != nil {
				routeDesc = describeRoute(decisions.ByRule, route.RuleTag, route.RuleIndex)
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else if err != common.ErrNoClue {
			errors.LogErrorInner(ctx, err, "failed to pick route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		d.publishDecision(routingLink, decisions.ByDefault, "", nil, true)
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}
	if routeDesc == "" {
		routeDesc = describeRoute(decisions.ByDefault, "", -1)
		d.publishDecision(routingLink, decisions.ByDefault, handler.Tag(), nil, false)
	}
	ob.Tag = handler.Tag()
	logRoute(ctx, destination, inTag, handler.Tag(), routeDesc)
	handler.Dispatch(ctx, link)
}

// logRoute writes the routing line of the error log and the line of the access log.
func logRoute(ctx context.Context, destination net.Destination, inTag, tag, routeDesc string) {
	if tag != "" {
		errors.LogInfo(ctx, "routing ", destination, " to [", tag, "]: ", routeDesc)
	} else {
		errors.LogInfo(ctx, "routing ", destination, " to the untagged outbound: ", routeDesc)
	}

	if inContext := log.AccessMessageFromContext(ctx); inContext != nil {
		// The line is written later, and the context may come here again
		// before that, by way of a loopback outbound: each time has its own.
		accessMessage := new(log.AccessMessage)
		*accessMessage = *inContext
		accessMessage.ID = uint32(c.IDFromContext(ctx))
		if tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else {
				accessMessage.Detour = inTag + " -> " + tag
			}
		}
		accessMessage.Route = routeDesc
		log.Record(accessMessage)
	}
}
