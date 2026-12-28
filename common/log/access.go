package log

import (
	"context"
	"strings"

	"github.com/xtls/xray-core/common/serial"
)

type logKey int

const (
	accessMessageKey logKey = iota
)

type AccessStatus string

const (
	AccessAccepted = AccessStatus("accepted")
	AccessRejected = AccessStatus("rejected")
)

type AccessMessage struct {
	// ID is the connection ID, as the error log prints it; 0 means none.
	ID     uint32
	From   interface{}
	To     interface{}
	Status AccessStatus
	Reason interface{}
	Email  string
	// Detour is what the brackets show: "inbound -> outbound".
	Detour string
	// Route says why the outbound was chosen: "default", "forced",
	// "rule #0", `rule "tag" (#0)`.
	Route string
}

// netAddrer is net.Destination, which this package cannot import.
type netAddrer interface {
	NetAddr() string
}

// String implements Message.
func (m *AccessMessage) String() string { return m.format(false) }

// ColorString implements ColorMessage.
func (m *AccessMessage) ColorString() string { return m.format(true) }

func (m *AccessMessage) format(color bool) string {
	builder := strings.Builder{}
	if m.ID != 0 {
		builder.WriteByte('[')
		writeID(&builder, color, m.ID)
		builder.WriteString("] ")
	}
	builder.WriteString("from")
	builder.WriteByte(' ')
	if from, ok := m.From.(netAddrer); ok {
		builder.WriteString(from.NetAddr())
	} else {
		builder.WriteString(serial.ToString(m.From))
	}
	builder.WriteByte(' ')
	if m.Status == AccessRejected {
		writeColored(&builder, color, colorRed, string(m.Status))
	} else {
		builder.WriteString(string(m.Status))
	}
	builder.WriteByte(' ')
	builder.WriteString(serial.ToString(m.To))

	if len(m.Detour) > 0 {
		builder.WriteString(" [")
		builder.WriteString(m.Detour)
		builder.WriteByte(']')
	}
	if len(m.Route) > 0 {
		builder.WriteByte(' ')
		builder.WriteString(m.Route)
	}

	if reason := serial.ToString(m.Reason); len(reason) > 0 {
		builder.WriteString(" ")
		builder.WriteString(reason)
	}

	if len(m.Email) > 0 {
		builder.WriteString(" email: ")
		builder.WriteString(m.Email)
	}

	return builder.String()
}

func ContextWithAccessMessage(ctx context.Context, accessMessage *AccessMessage) context.Context {
	return context.WithValue(ctx, accessMessageKey, accessMessage)
}

func AccessMessageFromContext(ctx context.Context) *AccessMessage {
	if accessMessage, ok := ctx.Value(accessMessageKey).(*AccessMessage); ok {
		return accessMessage
	}
	return nil
}
