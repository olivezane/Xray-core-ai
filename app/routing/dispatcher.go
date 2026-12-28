package routing

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// Dispatcher dispatches inbound requests to outbound handlers based on rules.
//
// xray:api:stable
type Dispatcher interface {
	// Dispatch returns a Ray for transporting data for the given request.
	Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error)
	DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error
}

// PreMatcher is a Dispatcher that can tell of some connections, before they are
// opened, that they are going to be blocked. An inbound that takes packets asks
// it, to refuse such a connection instead of opening it for nothing.
type PreMatcher interface {
	// PreMatch reports whether the connection that DispatchLink would be given
	// with ctx is refused, and how long the one who opens it is to wait for that.
	// payload is the first packet of UDP. A refused connection is logged as one
	// that was dispatched, and must not be.
	PreMatch(ctx context.Context, dest net.Destination, payload []byte) (delay time.Duration, refused bool)
}
