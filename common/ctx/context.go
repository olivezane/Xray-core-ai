package ctx

import (
	"context"
	"time"
)

type SessionKey int

// ID of a session.
type ID uint32

const (
	idSessionKey SessionKey = 0
)

// session is what a context has of the session: its ID, and since when it is there.
type session struct {
	id    ID
	since time.Time
}

// ContextWithID returns a new context with the given ID, of a session that
// starts now.
func ContextWithID(ctx context.Context, id ID) context.Context {
	return ContextWithIDSince(ctx, id, time.Now())
}

// ContextWithIDSince is ContextWithID for a session that is there already, to
// take it over from another context: since is what SinceFromContext returns.
func ContextWithIDSince(ctx context.Context, id ID, since time.Time) context.Context {
	return context.WithValue(ctx, idSessionKey, session{id: id, since: since})
}

// IDFromContext returns ID in this context, or 0 if not contained.
func IDFromContext(ctx context.Context) ID {
	s, _ := ctx.Value(idSessionKey).(session)
	return s.id
}

// SinceFromContext returns when the session of the ID in this context
// started, or the zero time if there is none.
func SinceFromContext(ctx context.Context) time.Time {
	s, _ := ctx.Value(idSessionKey).(session)
	return s.since
}

// ContextWithParents returns a new context derived from the father
// but also cancels when the mother is done.
func ContextWithParents(father, mother context.Context) (context.Context, context.CancelFunc) {
	child, cancel := context.WithCancel(father)
	if mother == nil {
		return child, cancel
	}
	if mother.Err() != nil {
		cancel()
		return child, cancel
	}
	stop := context.AfterFunc(mother, cancel)
	newCancel := func() {
		stop()
		cancel()
	}
	return child, newCancel
}
