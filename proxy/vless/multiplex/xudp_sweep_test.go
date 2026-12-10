package multiplex

import (
	"testing"
	"time"
)

// TestXUDPSweepRunsOnlyWhileFlowsRemain pins that the XUDP sweeper is not a
// timer every process runs from package load: it is scheduled when a flow is
// added and stops rescheduling itself once no flow is left.
func TestXUDPSweepRunsOnlyWhileFlowsRemain(t *testing.T) {
	XUDPManager.Lock()
	if XUDPManager.sweep != nil {
		XUDPManager.Unlock()
		t.Skip("another test of this package left a sweep scheduled")
	}
	id := [8]byte{0xfe, 0xed}
	XUDPManager.Map[id] = &inboundFlow{GlobalID: id, Expire: time.Now().Add(-time.Second)}
	scheduleXUDPSweepLocked()
	timer := XUDPManager.sweep
	XUDPManager.Unlock()
	if timer == nil {
		t.Fatal("adding a flow did not schedule a sweep")
	}

	// Run the sweep the timer would run a minute from now, in its place, so the
	// test binary is not left with a second sweep of its own.
	if !timer.Stop() {
		t.Fatal("the scheduled sweep ran before the test could take its place")
	}
	runXUDPSweep()

	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	if _, found := XUDPManager.Map[id]; found {
		t.Fatal("the expired flow was not swept")
	}
	if XUDPManager.sweep != nil {
		t.Fatal("a sweep was scheduled with no flows left")
	}
}
