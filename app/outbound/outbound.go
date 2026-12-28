package outbound

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

// Handler is the interface for handlers that process outbound connections.
//
// xray:api:stable
type Handler interface {
	common.Runnable
	Tag() string
	Dispatch(ctx context.Context, link *buf.Link)
	SenderSettings() *serial.TypedMessage
	ProxySettings() *serial.TypedMessage
}

// Refuser is a Handler, or the proxy of one, that can tell of some connections
// that it is going to block them before they are opened.
type Refuser interface {
	// MayRefuse reports whether Refuse refuses anything at all of an inbound
	// protocol.
	MayRefuse(inboundName string) bool
	// Refuse reports whether a connection to target is blocked without anything
	// being sent back, and after how long it is closed. ctx is what Dispatch is
	// going to get, the address of target is nil if it is not known yet. The
	// caller refuses the connection then, which is logged here as blocking it is.
	Refuse(ctx context.Context, target net.Destination) (delay time.Duration, refused bool)
}

// Manager selects, looks up, and manages outbound handlers.
type Manager interface {
	Select(selectors []string) []string
	GetHandler(tag string) Handler
	GetDefaultHandler() Handler
	ListHandlers(context.Context) []Handler
	AddHandler(context.Context, Handler) error
	RemoveHandler(context.Context, string) error
}
