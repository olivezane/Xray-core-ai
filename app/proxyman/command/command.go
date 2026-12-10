package command

import (
	"context"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	grpc "google.golang.org/grpc"
)

// InboundOperation is the interface for operations that applies to inbound handlers.
type InboundOperation interface {
	// ApplyInbound applies this operation to the given inbound handler.
	ApplyInbound(context.Context, inbound.Handler) error
}

// OutboundOperation is the interface for operations that applies to outbound handlers.
type OutboundOperation interface {
	// ApplyOutbound applies this operation to the given outbound handler.
	ApplyOutbound(context.Context, outbound.Handler) error
}

func getInbound(handler inbound.Handler) (proxy.Inbound, error) {
	gi, ok := handler.(proxy.GetInbound)
	if !ok {
		return nil, errors.New("can't get inbound proxy from handler.")
	}
	return gi.GetInbound(), nil
}

// ApplyInbound implements InboundOperation.
func (op *AddUserOperation) ApplyInbound(ctx context.Context, handler inbound.Handler) error {
	p, err := getInbound(handler)
	if err != nil {
		return err
	}
	um, ok := p.(proxy.UserManager)
	if !ok {
		return errors.New("proxy is not a UserManager")
	}
	mUser, err := op.User.ToMemoryUser()
	if err != nil {
		return errors.New("failed to parse user").Base(err)
	}
	return um.AddUser(ctx, mUser)
}

// ApplyInbound implements InboundOperation.
func (op *RemoveUserOperation) ApplyInbound(ctx context.Context, handler inbound.Handler) error {
	p, err := getInbound(handler)
	if err != nil {
		return err
	}
	um, ok := p.(proxy.UserManager)
	if !ok {
		return errors.New("proxy is not a UserManager")
	}
	if err := um.RemoveUser(ctx, op.Email); err != nil {
		return err
	}
	// A removed user must not keep proxying: close the connections it opened.
	if tracker, ok := handler.(inbound.SessionTracker); ok {
		closed := tracker.CloseSessions(ctx, func(s inbound.Session) bool {
			return s.Email == op.Email
		})
		if closed > 0 {
			errors.LogInfo(ctx, "closed ", closed, " connection(s) of removed user ", op.Email)
		}
	}
	return nil
}

// The messages of this service are its own: a handler crosses the API as a wire
// message, and is turned into the configuration the instance reads here, at the
// edge. The messages keep the field numbers of the configuration, so a handler
// crosses the API unchanged.

func InboundFromWire(wire *InboundHandlerConfig) *core.InboundHandlerConfig {
	if wire == nil {
		return nil
	}
	return &core.InboundHandlerConfig{
		Tag:              wire.Tag,
		ReceiverSettings: fromWireMessage(wire.ReceiverSettings),
		ProxySettings:    fromWireMessage(wire.ProxySettings),
	}
}

func InboundToWire(inbound *core.InboundHandlerConfig) *InboundHandlerConfig {
	if inbound == nil {
		return nil
	}
	return &InboundHandlerConfig{
		Tag:              inbound.Tag,
		ReceiverSettings: toWireMessage(inbound.ReceiverSettings),
		ProxySettings:    toWireMessage(inbound.ProxySettings),
	}
}

// toWireMessage renders a setting as the message the API carries. A setting is a
// plain value of the configuration model, and most of them are still messages of
// their own, so this is the one place where a configuration becomes a message.
func toWireMessage(settings any) *serial.TypedMessage {
	if settings == nil {
		return nil
	}
	if message, ok := settings.(*serial.TypedMessage); ok {
		return message
	}
	// A handler keeps the value it was created from, which may be a plain Go
	// configuration rather than a message; serial knows how to carry either.
	return serial.ToTypedMessage(settings)
}

func fromWireMessage(message *serial.TypedMessage) any {
	if message == nil {
		return nil
	}
	return message
}

func OutboundFromWire(wire *OutboundHandlerConfig) *core.OutboundHandlerConfig {
	if wire == nil {
		return nil
	}
	return &core.OutboundHandlerConfig{
		Tag:            wire.Tag,
		SenderSettings: fromWireMessage(wire.SenderSettings),
		ProxySettings:  fromWireMessage(wire.ProxySettings),
		Expire:         wire.Expire,
		Comment:        wire.Comment,
	}
}

func OutboundToWire(outbound *core.OutboundHandlerConfig) *OutboundHandlerConfig {
	if outbound == nil {
		return nil
	}
	return &OutboundHandlerConfig{
		Tag:            outbound.Tag,
		SenderSettings: toWireMessage(outbound.SenderSettings),
		ProxySettings:  toWireMessage(outbound.ProxySettings),
		Expire:         outbound.Expire,
		Comment:        outbound.Comment,
	}
}

type handlerServer struct {
	s   *core.Instance
	ihm inbound.Manager
	ohm outbound.Manager
}

func (s *handlerServer) AddInbound(ctx context.Context, request *AddInboundRequest) (*AddInboundResponse, error) {
	if err := core.AddInboundHandler(s.s, InboundFromWire(request.Inbound)); err != nil {
		return nil, err
	}

	return &AddInboundResponse{}, nil
}

func (s *handlerServer) RemoveInbound(ctx context.Context, request *RemoveInboundRequest) (*RemoveInboundResponse, error) {
	return &RemoveInboundResponse{}, s.ihm.RemoveHandler(ctx, request.Tag)
}

func (s *handlerServer) AlterInbound(ctx context.Context, request *AlterInboundRequest) (*AlterInboundResponse, error) {
	rawOperation, err := request.Operation.GetInstance()
	if err != nil {
		return nil, errors.New("unknown operation").Base(err)
	}
	operation, ok := rawOperation.(InboundOperation)
	if !ok {
		return nil, errors.New("not an inbound operation")
	}

	handler, err := s.ihm.GetHandler(ctx, request.Tag)
	if err != nil {
		return nil, errors.New("failed to get handler: ", request.Tag).Base(err)
	}

	return &AlterInboundResponse{}, operation.ApplyInbound(ctx, handler)
}

func (s *handlerServer) ListInbounds(ctx context.Context, request *ListInboundsRequest) (*ListInboundsResponse, error) {
	handlers := s.ihm.ListHandlers(ctx)
	response := &ListInboundsResponse{}
	if request.GetIsOnlyTags() {
		for _, handler := range handlers {
			response.Inbounds = append(response.Inbounds, InboundToWire(&core.InboundHandlerConfig{
				Tag: handler.Tag(),
			}))
		}
	} else {
		for _, handler := range handlers {
			response.Inbounds = append(response.Inbounds, InboundToWire(&core.InboundHandlerConfig{
				Tag:              handler.Tag(),
				ReceiverSettings: handler.ReceiverSettings(),
				ProxySettings:    handler.ProxySettings(),
			}))
		}
	}

	return response, nil
}

func (s *handlerServer) GetInboundUsers(ctx context.Context, request *GetInboundUserRequest) (*GetInboundUserResponse, error) {
	handler, err := s.ihm.GetHandler(ctx, request.Tag)
	if err != nil {
		return nil, errors.New("failed to get handler: ", request.Tag).Base(err)
	}
	p, err := getInbound(handler)
	if err != nil {
		return nil, err
	}
	um, ok := p.(proxy.UserManager)
	if !ok {
		return nil, errors.New("proxy is not a UserManager")
	}
	if len(request.Email) > 0 {
		return &GetInboundUserResponse{Users: []*protocol.User{protocol.ToProtoUser(um.GetUser(ctx, request.Email))}}, nil
	}
	result := make([]*protocol.User, 0, 100)
	users := um.GetUsers(ctx)
	for _, u := range users {
		result = append(result, protocol.ToProtoUser(u))
	}
	return &GetInboundUserResponse{Users: result}, nil
}

func (s *handlerServer) GetInboundUsersCount(ctx context.Context, request *GetInboundUserRequest) (*GetInboundUsersCountResponse, error) {
	handler, err := s.ihm.GetHandler(ctx, request.Tag)
	if err != nil {
		return nil, errors.New("failed to get handler: ", request.Tag).Base(err)
	}
	p, err := getInbound(handler)
	if err != nil {
		return nil, err
	}
	um, ok := p.(proxy.UserManager)
	if !ok {
		return nil, errors.New("proxy is not a UserManager")
	}
	return &GetInboundUsersCountResponse{Count: um.GetUsersCount(ctx)}, nil
}

func (s *handlerServer) AddOutbound(ctx context.Context, request *AddOutboundRequest) (*AddOutboundResponse, error) {
	if err := core.AddOutboundHandler(s.s, OutboundFromWire(request.Outbound)); err != nil {
		return nil, err
	}
	return &AddOutboundResponse{}, nil
}

func (s *handlerServer) RemoveOutbound(ctx context.Context, request *RemoveOutboundRequest) (*RemoveOutboundResponse, error) {
	return &RemoveOutboundResponse{}, s.ohm.RemoveHandler(ctx, request.Tag)
}

func (s *handlerServer) AlterOutbound(ctx context.Context, request *AlterOutboundRequest) (*AlterOutboundResponse, error) {
	rawOperation, err := request.Operation.GetInstance()
	if err != nil {
		return nil, errors.New("unknown operation").Base(err)
	}
	operation, ok := rawOperation.(OutboundOperation)
	if !ok {
		return nil, errors.New("not an outbound operation")
	}

	handler := s.ohm.GetHandler(request.Tag)
	return &AlterOutboundResponse{}, operation.ApplyOutbound(ctx, handler)
}

func (s *handlerServer) ListOutbounds(ctx context.Context, request *ListOutboundsRequest) (*ListOutboundsResponse, error) {
	handlers := s.ohm.ListHandlers(ctx)
	response := &ListOutboundsResponse{}
	for _, handler := range handlers {
		// Ignore gRPC outbound
		if _, ok := handler.(*commander.Outbound); ok {
			continue
		}
		response.Outbounds = append(response.Outbounds, OutboundToWire(&core.OutboundHandlerConfig{
			Tag:            handler.Tag(),
			SenderSettings: handler.SenderSettings(),
			ProxySettings:  handler.ProxySettings(),
		}))
	}
	return response, nil
}

func (s *handlerServer) mustEmbedUnimplementedHandlerServiceServer() {}

type service struct {
	v *core.Instance
}

func (s *service) Register(server *grpc.Server) {
	hs := &handlerServer{
		s: s.v,
	}
	var err error
	hs.ihm, err = core.RequireFeature[inbound.Manager](s.v)
	common.Must(err)
	hs.ohm, err = core.RequireFeature[outbound.Manager](s.v)
	common.Must(err)
	RegisterHandlerServiceServer(server, hs)

	// For compatibility purposes
	vCoreDesc := HandlerService_ServiceDesc
	vCoreDesc.ServiceName = "v2ray.core.app.proxyman.command.HandlerService"
	server.RegisterService(&vCoreDesc, hs)
}

// ConfigObjects is what this package creates from a configuration, for
// main/distro/all to install: nothing registers itself here, so this is the whole
// surface this package adds to the configuration table.
var ConfigObjects = []common.ConfigObject{
	{
		Config: (*Config)(nil),
		New: func(ctx context.Context, cfg any) (any, error) {
			s := core.MustFromContext(ctx)
			return &service{v: s}, nil
		},
	},
}
