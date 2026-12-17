package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"

	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/dns"
	udp_proto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

// ClassicNameServer implemented traditional UDP DNS.
type ClassicNameServer struct {
	sync.RWMutex
	cacheController *CacheController
	address         *net.Destination
	requests        map[uint16]*udpDnsRequest
	udpServer       *routing.UDPDispatcher
	requestsCleanup *task.Periodic
	clientIP        net.IP
}

type udpDnsRequest struct {
	dnsRequest
	ctx   context.Context
	errCh chan<- error // fails the waiting query at once when no usable answer comes, may be nil
}

// NewClassicNameServer creates udp server object for remote resolving.
func NewClassicNameServer(address net.Destination, dispatcher routing.Dispatcher, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) *ClassicNameServer {
	// default to 53 if unspecific
	if address.Port == 0 {
		address.Port = net.Port(53)
	}

	s := &ClassicNameServer{
		cacheController: NewCacheController(strings.ToUpper(address.String()), disableCache, serveStale, serveExpiredTTL),
		address:         &address,
		requests:        make(map[uint16]*udpDnsRequest),
		clientIP:        clientIP,
	}
	s.requestsCleanup = &task.Periodic{
		Interval: time.Minute,
		Execute:  s.RequestsCleanup,
	}
	s.udpServer = routing.NewUDPDispatcher(dispatcher, s.HandleResponse)

	errors.LogInfo(context.Background(), "DNS: created UDP client initialized for ", address.NetAddr())
	return s
}

// Close implements common.Closable.
func (s *ClassicNameServer) Close() error {
	return errors.Combine(s.udpServer.Close(), s.requestsCleanup.Close(), s.cacheController.Close())
}

// NewUDPNameServer creates a UDP DNS client from a URL.
func NewUDPNameServer(url *url.URL, dispatcher routing.Dispatcher, local bool, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*ClassicNameServer, error) {
	if url.Hostname() == "" {
		return nil, errors.New("missing UDP nameserver host")
	}
	port := net.Port(53)
	if url.Port() != "" {
		var err error
		if port, err = net.PortFromString(url.Port()); err != nil {
			return nil, err
		}
	}
	if local {
		dispatcher = &localUDPDispatcher{dispatcher}
	}
	s := NewClassicNameServer(net.UDPDestination(net.ParseAddress(url.Hostname()), port), dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP)
	if local {
		s.cacheController.name = "UDPL//" + s.address.NetAddr()
	}
	return s, nil
}

type localUDPDispatcher struct {
	routing.Dispatcher
}

func (*localUDPDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error) {
	conn, err := internet.DialSystem(ctx, dest, nil)
	if err != nil {
		return nil, err
	}
	return &buf.Link{
		Reader: &struct {
			buf.Reader
			io.Closer
		}{buf.NewPacketReader(conn), conn},
		Writer: buf.NewWriter(conn),
	}, nil
}

// Name implements Server.
func (s *ClassicNameServer) Name() string {
	return s.cacheController.name
}

// IsDisableCache implements Server.
func (s *ClassicNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

// RequestsCleanup clears expired items from cache
func (s *ClassicNameServer) RequestsCleanup() error {
	now := time.Now()
	s.Lock()
	defer s.Unlock()

	if len(s.requests) == 0 {
		return errors.New(s.Name(), " nothing to do. stopping...")
	}

	for id, req := range s.requests {
		if req.expire.Before(now) {
			delete(s.requests, id)
		}
	}

	if len(s.requests) == 0 {
		s.requests = make(map[uint16]*udpDnsRequest)
	}

	return nil
}

// HandleResponse handles udp response packet from remote DNS server.
func (s *ClassicNameServer) HandleResponse(ctx context.Context, packet *udp_proto.Packet) {
	payload := packet.Payload
	raw := payload.Bytes()
	defer payload.Release()

	id, err := peekID(raw)
	if err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " fail to parse responded DNS udp")
		return
	}

	s.Lock()
	req, ok := s.requests[id]
	s.Unlock()
	if !ok {
		errors.LogError(ctx, s.Name(), " cannot find the pending request")
		return
	}

	ipRec, err := parseResponse(raw, &req.dnsRequest)
	if err != nil {
		// not our answer (RFC5452 §9.1), keep the request pending so the real one still counts
		errors.LogErrorInner(ctx, err, s.Name(), " fail to parse responded DNS udp")
		return
	}

	s.Lock()
	delete(s.requests, id)
	s.Unlock()

	// if truncated, retry with EDNS0 option(udp payload size: 1350)
	if ipRec.RawHeader.Truncated {
		if len(req.msg.Additionals) != 0 {
			// RFC1035 §4.1.1: TC means the answer was cut off, so it is not cached as is.
			err := errors.New(s.Name(), " still truncated with EDNS0, discarding response for ", req.domain)
			errors.LogError(ctx, err)
			if req.errCh != nil {
				select { // buffered for every request of the query, never blocks unless the waiter is gone
				case req.errCh <- err:
				default:
				}
			}
			return
		}
		// copy necessary meta data from original request
		// and add EDNS0 option
		opt := new(dnsmessage.Resource)
		common.Must(opt.Header.SetEDNS0(1350, 0xfe00, true))
		opt.Body = &dnsmessage.OPTResource{}
		newMsg := *req.msg
		newReq := *req
		newMsg.Additionals = append(newMsg.Additionals, *opt)
		newMsg.ID = s.newReqID()
		newReq.msg = &newMsg
		s.addPendingRequest(&newReq)
		b, _ := dns.PackMessage(newReq.msg)
		s.udpServer.Dispatch(toDnsContext(newReq.ctx, s.address.String()), *s.address, b)
		return
	}

	s.cacheController.updateRecord(&req.dnsRequest, ipRec)
}

func (s *ClassicNameServer) newReqID() uint16 {
	// RFC5452 §9.2: the query ID has to be unpredictable. crypto/rand.Read never fails since Go 1.24.
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func (s *ClassicNameServer) addPendingRequest(req *udpDnsRequest) {
	s.Lock()
	// The ID is random (RFC5452 §9.2), so it can collide with a request in
	// flight: regenerate until it is free, otherwise the older request is
	// silently dropped and only times out. The caller packs req.msg after this.
	for {
		if _, busy := s.requests[req.msg.ID]; !busy {
			break
		}
		req.msg.ID = s.newReqID()
	}
	id := req.msg.ID
	req.expire = time.Now().Add(time.Second * 8)
	s.requests[id] = req
	s.Unlock()
	common.Must(s.requestsCleanup.Start())
}

// getCacheController implements CachedNameserver.
func (s *ClassicNameServer) getCacheController() *CacheController {
	return s.cacheController
}

// sendQuery implements CachedNameserver.
func (s *ClassicNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
	errors.LogInfo(ctx, s.Name(), " querying DNS for: ", fqdn)

	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, 0))
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to build dns query for ", fqdn)
		if noResponseErrCh != nil {
			if option.IPv4Enable {
				noResponseErrCh <- err
			}
			if option.IPv6Enable {
				noResponseErrCh <- err
			}
		}
		return
	}

	for _, req := range reqs {
		udpReq := &udpDnsRequest{
			dnsRequest: *req,
			ctx:        ctx,
			errCh:      noResponseErrCh,
		}
		s.addPendingRequest(udpReq)
		b, err := dns.PackMessage(req.msg)
		if err != nil {
			errors.LogErrorInner(ctx, err, "failed to pack dns query")
			if noResponseErrCh != nil {
				noResponseErrCh <- err
			}
			return
		}
		s.udpServer.Dispatch(toDnsContext(ctx, s.address.String()), *s.address, b)
	}
}

// QueryIP implements Server.
func (s *ClassicNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
