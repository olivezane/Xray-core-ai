package command

import (
	"context"
	"time"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/errors"
	"google.golang.org/grpc"
)

// routingServer is an implementation of RoutingService.
type routingServer struct {
	router       *router.Router
	routingStats stats.Channel
	// feed, when set, replaces routingStats: it carries the instance's
	// routing decisions.
	feed *decisions.Feed
}

func (s *routingServer) GetBalancerInfo(ctx context.Context, request *GetBalancerInfoRequest) (*GetBalancerInfoResponse, error) {
	ret := &GetBalancerInfoResponse{Balancer: &BalancerMsg{}}
	if !s.router.Enabled() {
		return ret, nil
	}
	override, err := s.router.GetOverrideTarget(request.GetTag())
	if err != nil {
		return nil, err
	}
	ret.Balancer.Override = &OverrideInfo{Target: override}
	targets, err := s.router.GetPrincipleTarget(request.GetTag())
	if err != nil {
		errors.LogInfoInner(ctx, err, "unable to obtain principle target")
	} else {
		ret.Balancer.PrincipleTarget = &PrincipleTargetInfo{Tag: targets}
	}
	return ret, nil
}

func (s *routingServer) OverrideBalancerTarget(ctx context.Context, request *OverrideBalancerTargetRequest) (*OverrideBalancerTargetResponse, error) {
	if !s.router.Enabled() {
		return nil, errors.New("unsupported router implementation")
	}
	return &OverrideBalancerTargetResponse{}, s.router.SetOverrideTarget(request.BalancerTag, request.Target)
}

func (s *routingServer) AddRule(ctx context.Context, request *AddRuleRequest) (*AddRuleResponse, error) {
	return &AddRuleResponse{}, s.router.AddRule(request.Config, request.ShouldAppend)
}

func (s *routingServer) RemoveRule(ctx context.Context, request *RemoveRuleRequest) (*RemoveRuleResponse, error) {
	return &RemoveRuleResponse{}, s.router.RemoveRule(request.RuleTag)
}

func (s *routingServer) ListRule(ctx context.Context, request *ListRuleRequest) (*ListRuleResponse, error) {
	response := &ListRuleResponse{}
	for _, route := range s.router.ListRule() {
		response.Rules = append(response.Rules, &ListRuleItem{
			Tag:     route.GetOutboundTag(),
			RuleTag: route.GetRuleTag(),
		})
	}
	return response, nil
}

// NewRoutingServer creates a statistics service with statistics manager.
func NewRoutingServer(router *router.Router, routingStats stats.Channel) RoutingServiceServer {
	return &routingServer{
		router:       router,
		routingStats: routingStats,
	}
}

func (s *routingServer) TestRoute(ctx context.Context, request *TestRouteRequest) (*RoutingContext, error) {
	if request.RoutingContext == nil {
		return nil, errors.New("Invalid routing request.")
	}
	// A test routes no connection: no webhook, and balancers keep their turn.
	route, err := s.router.EvaluateRoute(AsRoutingContext(request.RoutingContext))
	if err != nil {
		return nil, err
	}
	if request.PublishResult && s.feed != nil {
		s.feed.Publish(decisions.Snapshot(AsRoutingContext(request.RoutingContext), decisions.ByRule, route.GetOutboundTag(), route))
	} else if request.PublishResult && s.routingStats != nil {
		publishCtx, _ := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		s.routingStats.Publish(publishCtx, route)
	}
	return AsProtobufMessage(request.FieldSelectors)(route), nil
}

// decisionBuffer is how many decisions a watcher may fall behind before it
// loses some.
const decisionBuffer = 1024

func (s *routingServer) SubscribeRoutingStats(request *SubscribeRoutingStatsRequest, stream RoutingService_SubscribeRoutingStatsServer) error {
	if s.feed != nil {
		return s.streamDecisions(request, stream)
	}
	if s.routingStats == nil {
		return errors.New("Routing statistics not enabled.")
	}
	genMessage := AsProtobufMessage(request.FieldSelectors)
	subscriber, err := stats.SubscribeRunnableChannel(s.routingStats)
	if err != nil {
		return err
	}
	defer stats.UnsubscribeClosableChannel(s.routingStats, subscriber)
	for {
		select {
		case value, ok := <-subscriber:
			if !ok {
				return errors.New("Upstream closed the subscriber channel.")
			}
			route, ok := value.(routing.Route)
			if !ok {
				return errors.New("Upstream sent malformed statistics.")
			}
			err := stream.Send(genMessage(route))
			if err != nil {
				return err
			}
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

// streamDecisions sends the instance's routing decisions until the client
// goes away.
func (s *routingServer) streamDecisions(request *SubscribeRoutingStatsRequest, stream RoutingService_SubscribeRoutingStatsServer) error {
	genMessage := AsProtobufMessage(request.FieldSelectors)
	sub := s.feed.Subscribe(decisionBuffer)
	defer sub.Close()
	for {
		select {
		case d := <-sub.C():
			if err := stream.Send(genMessage(d)); err != nil {
				return err
			}
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

func (s *routingServer) mustEmbedUnimplementedRoutingServiceServer() {}

type service struct {
	router *router.Router
	feed   *decisions.Feed
}

func (s *service) Register(server *grpc.Server) {
	rs := &routingServer{router: s.router, feed: s.feed}
	RegisterRoutingServiceServer(server, rs)

	// For compatibility purposes
	vCoreDesc := RoutingService_ServiceDesc
	vCoreDesc.ServiceName = "v2ray.core.app.router.command.RoutingService"
	server.RegisterService(&vCoreDesc, rs)
}

func NewService(_ context.Context, _ *Config, deps Deps) (commander.Service, error) {
	if deps.Router == nil {
		return nil, errors.New("routing service requires a router")
	}
	return &service{router: deps.Router, feed: deps.Decisions}, nil
}
