package tun

import (
	"io"
	"testing"
	"time"
)

// What is armed is ticked once, not before the tick that it was armed for, and the clock stops when nothing is armed.
func TestClock(t *testing.T) {
	var k clock
	s := &stack{}
	ticked := make(chan time.Time, 2)
	c := &tcpConn{stack: s, err: io.EOF}
	start := time.Now()
	// a connection that is gone is ticked as well, it finds out by itself
	k.arm(c, 3*tcpTick)
	k.mu.Lock()
	if !k.running || k.armed != 1 || len(k.slots[3]) != 1 {
		t.Fatal("not armed for the third tick")
	}
	k.mu.Unlock()
	go func() {
		for k.mu.Lock(); k.armed != 0; k.mu.Lock() {
			k.mu.Unlock()
			time.Sleep(time.Millisecond)
		}
		k.mu.Unlock()
		ticked <- time.Now()
	}()
	if d := (<-ticked).Sub(start); d < 2*tcpTick {
		t.Fatal("ticked after ", d)
	}
	for deadline := time.Now().Add(time.Second); ; time.Sleep(10 * time.Millisecond) {
		k.mu.Lock()
		running := k.running
		k.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the clock goes on with nothing armed")
		}
	}
}
