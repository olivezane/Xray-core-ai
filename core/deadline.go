package core

import (
	"sync"
	"time"
)

// deadline is a settable point in time after which waits are abandoned. It
// signals by closing a channel, so a wait selects on it alongside the data it
// waits for, without a goroutine per wait. Setting a new time, or the zero
// time for none, takes effect on waits already in progress.
type deadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired chan struct{} // closed once the deadline has passed
}

func newDeadline() *deadline {
	return &deadline{expired: make(chan struct{})}
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		<-d.expired // The timer fired: wait until it has closed the channel.
	}
	d.timer = nil

	passed := isClosed(d.expired)
	if t.IsZero() {
		if passed {
			d.expired = make(chan struct{})
		}
		return
	}
	if wait := time.Until(t); wait > 0 {
		if passed {
			d.expired = make(chan struct{})
		}
		expired := d.expired
		d.timer = time.AfterFunc(wait, func() { close(expired) })
		return
	}
	if !passed {
		close(d.expired)
	}
}

// wait returns a channel that is closed once the deadline in effect passes.
func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.expired
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
