package tun

import (
	"sync"
	"time"
)

// clockSlots is how many ticks ahead a connection can be armed, more than the ticks of tcpLinger
const clockSlots = 512

// clock ticks the connections of a stack that wait for something, every tcpTick: one goroutine for all of them in
// place of a timer and a goroutine for each that fires, and none while nothing waits. It is a wheel of a slot for
// every tick ahead, and a connection is ticked once for every time it was armed, when its slot comes. The first tick
// of that may be short, as with any tick that is counted from where it is: what is armed for one tick is ticked
// before tcpTick has passed, and what is armed for more ticks at the start of the last of them.
// A tick that waits for a tun that takes no more holds up the others, which would wait for the same tun
type clock struct {
	mu      sync.Mutex
	now     uint32
	slots   [clockSlots][]*tcpConn
	armed   int
	running bool
}

// arm has c ticked after d, or at the tick before that
func (k *clock) arm(c *tcpConn, d time.Duration) {
	ticks := uint32(min(max(d/tcpTick, 1), clockSlots-1))
	k.mu.Lock()
	slot := &k.slots[(k.now+ticks)%clockSlots]
	*slot = append(*slot, c)
	k.armed++
	if !k.running {
		k.running = true
		go k.run()
	}
	k.mu.Unlock()
}

// stop forgets what is armed, of connections that are gone
func (k *clock) stop() {
	k.mu.Lock()
	for i := range k.slots {
		clear(k.slots[i])
		k.slots[i] = k.slots[i][:0]
	}
	k.armed = 0
	k.mu.Unlock()
}

// run ticks the connections of every slot as it comes, until nothing is armed
func (k *clock) run() {
	ticker := time.NewTicker(tcpTick)
	defer ticker.Stop()
	var due []*tcpConn
	for range ticker.C {
		k.mu.Lock()
		k.now++
		// the slot takes what was ticked the last time, for what is armed for it from now on
		slot := &k.slots[k.now%clockSlots]
		due, *slot = *slot, due[:0]
		k.armed -= len(due)
		if len(due) == 0 && k.armed == 0 {
			k.running = false
			k.mu.Unlock()
			return
		}
		k.mu.Unlock()
		for i, c := range due {
			c.tick()
			due[i] = nil
		}
	}
}
