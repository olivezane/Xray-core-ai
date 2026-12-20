package log

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/signal/semaphore"
)

type stuckWriter struct{ block chan struct{} }

func (w stuckWriter) Write(string) error { <-w.block; return nil }
func (w stuckWriter) Close() error       { return nil }

// Messages are buffered but no writer goroutine runs (it left after being
// idle before they arrived), and the writer is stuck: Close still returns
// within its one-second bound.
func TestCloseBoundedWhenWriterStuck(t *testing.T) {
	w := stuckWriter{block: make(chan struct{})}
	defer close(w.block)
	l := &generalLogger{
		creator: func() Writer { return w },
		buffer:  make(chan Message, 128),
		access:  semaphore.New(1),
		done:    done.New(),
	}
	l.buffer <- &GeneralMessage{Content: "stranded"}

	returned := make(chan struct{})
	go func() {
		l.Close()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return within its bound")
	}
}
