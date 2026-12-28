package router

import (
	"maps"
	"slices"

	"github.com/xtls/xray-core/common/net"
)

// Detach returns a copy of c that shares nothing with the session c was made
// from, so it can be kept and read later from another goroutine. It has the
// addresses of the connection itself: a target domain is not resolved, now or
// when the copy is read.
func (c *Context) Detach() *Context {
	d := *c
	d.IPs = &IPs{
		Source: cloneIPs(c.GetSourceIPs()),
		Target: cloneIPs(c.originalIPs()),
		Local:  cloneIPs(c.GetLocalIPs()),
	}
	d.Attributes = maps.Clone(c.Attributes)
	d.ctx, d.inbound, d.outbound, d.lookup = nil, nil, nil, nil
	return &d
}

func cloneIPs(ips []net.IP) []net.IP {
	if ips == nil {
		return nil
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = slices.Clone(ip)
	}
	return out
}
