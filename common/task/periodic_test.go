package task_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/task"
)

func TestPeriodicTaskStop(t *testing.T) {
	var value atomic.Int32
	task := &Periodic{
		Interval: time.Second * 2,
		Execute: func() error {
			value.Add(1)
			return nil
		},
	}
	common.Must(task.Start())
	time.Sleep(time.Second * 5)
	common.Must(task.Close())
	if v := value.Load(); v != 2 {
		t.Fatal("expected 2, but got ", v)
	}
	time.Sleep(time.Second * 4)
	if v := value.Load(); v != 2 {
		t.Fatal("expected 2, but got ", v)
	}
	common.Must(task.Start())
	time.Sleep(time.Second * 3)
	if v := value.Load(); v != 3 {
		t.Fatal("Expected 3, but ", v)
	}
	common.Must(task.Close())
}
