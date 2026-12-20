package retry_test

import (
	goerrors "errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	. "github.com/xtls/xray-core/common/retry"
)

var errorTestOnly = errors.New("this is a fake error")

func TestNoRetry(t *testing.T) {
	startTime := time.Now().Unix()
	err := Timed(10, 100000).On(func() error {
		return nil
	})
	endTime := time.Now().Unix()

	common.Must(err)
	if endTime < startTime {
		t.Error("endTime < startTime: ", startTime, " -> ", endTime)
	}
}

func TestRetryOnce(t *testing.T) {
	startTime := time.Now()
	called := 0
	err := Timed(10, 1000).On(func() error {
		if called == 0 {
			called++
			return errorTestOnly
		}
		return nil
	})
	duration := time.Since(startTime)

	common.Must(err)
	if v := int64(duration / time.Millisecond); v < 900 {
		t.Error("duration: ", v)
	}
}

func TestRetryMultiple(t *testing.T) {
	startTime := time.Now()
	called := 0
	err := Timed(10, 1000).On(func() error {
		if called < 5 {
			called++
			return errorTestOnly
		}
		return nil
	})
	duration := time.Since(startTime)

	common.Must(err)
	if v := int64(duration / time.Millisecond); v < 4900 {
		t.Error("duration: ", v)
	}
}

func TestRetryExhausted(t *testing.T) {
	startTime := time.Now()
	called := 0
	err := Timed(2, 1000).On(func() error {
		called++
		return errorTestOnly
	})
	duration := time.Since(startTime)

	if !goerrors.Is(err, ErrRetryFailed) {
		t.Error("cause: ", err)
	}

	if v := int64(duration / time.Millisecond); v < 1900 {
		t.Error("duration: ", v)
	}
}

func TestExponentialBackoff(t *testing.T) {
	startTime := time.Now()
	called := 0
	err := ExponentialBackoff(10, 100).On(func() error {
		called++
		return errorTestOnly
	})
	duration := time.Since(startTime)

	if !goerrors.Is(err, ErrRetryFailed) {
		t.Error("cause: ", err)
	}
	if v := int64(duration / time.Millisecond); v < 4000 {
		t.Error("duration: ", v)
	}
}

func TestRetryErrorText(t *testing.T) {
	err := Timed(3, 0).On(func() error {
		return errorTestOnly
	})
	if want := "common/retry: failed after 3 attempts > " + errorTestOnly.Error(); err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if errors.Cause(err) != errorTestOnly {
		t.Errorf("cause = %v, want the last attempt's error", errors.Cause(err))
	}
}

func TestRetryErrorKeepsEarlier(t *testing.T) {
	e1, e2 := errors.New("first"), errors.New("second")
	attempt := 0
	err := Timed(3, 0).On(func() error {
		attempt++
		if attempt == 1 {
			return e1
		}
		return e2
	})
	if want := "common/retry: failed after 3 attempts (earlier: " + e1.Error() + ") > " + e2.Error(); err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

func TestRetryErrorIsThroughWrap(t *testing.T) {
	err := Timed(2, 0).On(func() error {
		return errorTestOnly
	})
	if !goerrors.Is(errors.New("outer").Base(err), ErrRetryFailed) {
		t.Error("a wrapped retry error does not match ErrRetryFailed")
	}
}
