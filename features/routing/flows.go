package routing

import (
	"time"

	"github.com/xtls/xray-core/common/net"
)

// Flow is a snapshot of one request the dispatcher is carrying: what asked for
// it, where it was routed and how much it moved so far. A multiplexed connection
// carries one flow per stream.
//
// xray:api:beta
type Flow struct {
	ID    uint64
	Start time.Time
	// Inbound is the tag of the inbound the request came in on, Source the peer
	// and User the email it authenticated as. All empty for a request Xray made
	// itself, such as a health probe.
	Inbound string
	Source  net.Destination
	User    string
	// Target is the destination as the client asked for it.
	Target net.Destination
	// Domain and Protocol are what sniffing found, if it ran and found anything.
	Domain   string
	Protocol string
	// Outbound is the handler the request was given to; empty until routed.
	Outbound string
	// Rule, RuleIndex and Balancer say how it was routed: RuleIndex is -1 when
	// no rule matched and the default outbound took it.
	Rule      string
	RuleIndex int
	Balancer  string
	// Upload is what the client sent, Download what it received, in bytes.
	Upload   int64
	Download int64
}

// FlowTracker is a dispatcher that keeps the flows it carries.
//
// xray:api:beta
type FlowTracker interface {
	// TrackFlows turns tracking on for the flows dispatched from now on. Until
	// it is called, a dispatcher keeps no table and counts nothing.
	TrackFlows()
	// Flows returns a snapshot of the flows being carried, oldest first.
	Flows() []Flow
	// CloseFlows ends the flows matching match and reports how many. A nil
	// match ends every flow.
	CloseFlows(match func(*Flow) bool) int
	// FlowTotals are the bytes every flow moved since tracking began, the ended
	// ones included.
	FlowTotals() (upload, download int64)
}
