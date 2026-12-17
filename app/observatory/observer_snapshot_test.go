package observatory

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/outbound"
)

type emptyOutboundManager struct {
	outbound.Manager
	selects chan struct{}
}

func (m *emptyOutboundManager) Select([]string) []string {
	select {
	case m.selects <- struct{}{}:
	default:
	}
	return nil
}

func observationOf(t testing.TB, o *Observer) []*OutboundStatus {
	t.Helper()
	msg, err := o.GetObservation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return msg.(*ObservationResult).Status
}

func TestObservationIsASnapshot(t *testing.T) {
	o := &Observer{}
	o.updateStatusForResult("a", &ProbeResult{Alive: true, Delay: 10})

	first := observationOf(t, o)
	if len(first) != 1 || !first[0].Alive || first[0].Delay != 10 {
		t.Fatalf("unexpected observation %v", first)
	}

	o.updateStatusForResult("a", &ProbeResult{Alive: false, LastErrorReason: "down"})
	if !first[0].Alive || first[0].Delay != 10 {
		t.Fatal("a later probe changed an earlier observation")
	}

	second := observationOf(t, o)
	second[0].Alive = true
	second[0].OutboundTag = "changed"
	third := observationOf(t, o)
	if third[0].Alive || third[0].OutboundTag != "a" {
		t.Fatal("changing an observation changed the observer")
	}
}

func TestObservationConcurrentAccess(t *testing.T) {
	o := &Observer{}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				tag := fmt.Sprintf("out-%d", (i+j)%8)
				o.updateStatusForResult(tag, &ProbeResult{Alive: j%2 == 0, Delay: int64(j)})
				if j%50 == 0 {
					o.clearRemovedOutbounds([]string{"out-0", "out-1", "out-2"})
				}
			}
		}()
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				for _, status := range observationOf(t, o) {
					_ = status.Alive
					_ = status.Delay
				}
			}
		}()
	}
	wg.Wait()
}

func TestObserverCloseWaitsForProbing(t *testing.T) {
	manager := &emptyOutboundManager{selects: make(chan struct{}, 1)}
	o := New(context.Background(), &Config{SubjectSelector: []string{"x"}, ProbeInterval: int64(time.Hour)}, manager, nil)
	if err := o.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-manager.selects:
	case <-time.After(5 * time.Second):
		t.Fatal("probing did not start")
	}
	done := make(chan struct{})
	go func() {
		o.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	select {
	case <-o.background:
	default:
		t.Fatal("Close returned before the probing loop ended")
	}
}

func BenchmarkGetObservation(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			o := &Observer{}
			for i := range n {
				o.updateStatusForResult(fmt.Sprintf("out-%d", i), &ProbeResult{Alive: true, Delay: int64(i)})
			}
			b.ReportAllocs()
			for b.Loop() {
				_, _ = o.GetObservation(context.Background())
			}
		})
	}
}
