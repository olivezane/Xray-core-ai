package task_test

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/task"
)

// TestPeriodicTaskStop drives the task on the synthetic clock, so it runs in
// microseconds instead of the twelve real seconds the same assertions used to
// need, and the counter is read only after synctest.Wait has reported that no
// goroutine of the bubble can make progress.
func TestPeriodicTaskStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var value atomic.Int64
		task := &Periodic{
			Interval: 2 * time.Second,
			Execute: func() error {
				value.Add(1)
				return nil
			},
		}

		common.Must(task.Start())
		time.Sleep(5 * time.Second)
		synctest.Wait()
		common.Must(task.Close())
		if got := value.Load(); got != 2 {
			t.Fatal("expected 2, but got ", got)
		}

		time.Sleep(4 * time.Second)
		synctest.Wait()
		if got := value.Load(); got != 2 {
			t.Fatal("expected 2, but got ", got)
		}

		common.Must(task.Start())
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if got := value.Load(); got != 3 {
			t.Fatal("expected 3, but got ", got)
		}
		common.Must(task.Close())
	})
}

// TestPeriodicTaskErrorStops checks the other way a periodic task ends: a
// failing Execute stops the timer chain instead of re-arming it.
func TestPeriodicTaskErrorStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int64
		task := &Periodic{
			Interval: time.Second,
			Execute: func() error {
				runs.Add(1)
				return errExecute
			},
		}

		common.Must(task.Start())
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := runs.Load(); got != 1 {
			t.Fatal("expected 1 run before the task stopped, but got ", got)
		}
		common.Must(task.Close())
	})
}

var errExecute = errors.New("execute failed")
