package internet

import (
	"context"
	"maps"

	"github.com/xtls/xray-core/common/errors"
)

// TransportTable is a fixed set of transports. An instance takes one when it
// is built, so that changes to Transports afterwards do not reach it.
type TransportTable struct {
	transports map[string]Transport
}

// NewTransportTable returns a table holding a copy of transports.
func NewTransportTable(transports map[string]Transport) *TransportTable {
	return &TransportTable{transports: maps.Clone(transports)}
}

// Get returns the transport registered under name. A nil table reads
// Transports as it is now.
func (t *TransportTable) Get(name string) (Transport, bool) {
	if t == nil {
		transport, ok := Transports[name]
		return transport, ok
	}
	transport, ok := t.transports[name]
	return transport, ok
}

// NewConfig returns the default configuration of the transport name.
func (t *TransportTable) NewConfig(name string) (interface{}, error) {
	transport, _ := t.Get(name)
	if transport.NewConfig == nil {
		return nil, errors.New("unknown transport protocol: ", name)
	}
	return transport.NewConfig(), nil
}

// ToMemoryStreamConfig is ToMemoryStreamConfig with the default transport
// settings taken from t.
func (t *TransportTable) ToMemoryStreamConfig(s *StreamConfig) (*MemoryStreamConfig, error) {
	return toMemoryStreamConfig(s, t)
}

type transportTableKey struct{}

// ContextWithTransportTable returns a context whose handlers are built with
// the transports of table.
func ContextWithTransportTable(ctx context.Context, table *TransportTable) context.Context {
	return context.WithValue(ctx, transportTableKey{}, table)
}

// TransportTableFromContext returns the table ctx carries, or nil, which
// reads Transports as it is.
func TransportTableFromContext(ctx context.Context) *TransportTable {
	table, _ := ctx.Value(transportTableKey{}).(*TransportTable)
	return table
}
