package retry // import "github.com/xtls/xray-core/common/retry"

import (
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

var ErrRetryFailed = errors.New("all retry attempts failed")

// Strategy is a way to retry on a specific function.
type Strategy interface {
	// On performs a retry on a specific function, until it doesn't return any error.
	On(func() error) error
}

type retryer struct {
	totalAttempt int
	nextDelay    func() uint32
}

// On implements Strategy.On.
func (r *retryer) On(method func() error) error {
	attempt := 0
	accumulatedError := make([]error, 0, r.totalAttempt)
	for attempt < r.totalAttempt {
		err := method()
		if err == nil {
			return nil
		}
		numErrors := len(accumulatedError)
		if numErrors == 0 || err.Error() != accumulatedError[numErrors-1].Error() {
			accumulatedError = append(accumulatedError, err)
		}
		delay := r.nextDelay()
		time.Sleep(time.Duration(delay) * time.Millisecond)
		attempt++
	}
	if len(accumulatedError) == 0 {
		return retryError{errors.New("failed after 0 attempts")}
	}
	last := accumulatedError[len(accumulatedError)-1]
	var earlier strings.Builder
	for i, err := range accumulatedError[:len(accumulatedError)-1] {
		if i == 0 {
			earlier.WriteString(" (earlier: ")
		} else {
			earlier.WriteString("; ")
		}
		earlier.WriteString(err.Error())
	}
	if earlier.Len() > 0 {
		earlier.WriteByte(')')
	}
	return retryError{errors.New("failed after ", r.totalAttempt, " attempts", earlier.String()).Base(last)}
}

// retryError reads "failed after N attempts > <last attempt's error>" and
// matches ErrRetryFailed. It is its own root cause, as before: callers treat
// a root cause of io.EOF or io.ErrClosedPipe as a normal close, and a dial
// that failed that way every time is still a failure.
type retryError struct {
	err *errors.Error
}

func (e retryError) Error() string { return e.err.Error() }

func (retryError) Is(target error) bool {
	return target == ErrRetryFailed
}

// Timed returns a retry strategy with fixed interval.
func Timed(attempts int, delay uint32) Strategy {
	return &retryer{
		totalAttempt: attempts,
		nextDelay: func() uint32 {
			return delay
		},
	}
}

func ExponentialBackoff(attempts int, delay uint32) Strategy {
	nextDelay := uint32(0)
	return &retryer{
		totalAttempt: attempts,
		nextDelay: func() uint32 {
			r := nextDelay
			nextDelay += delay
			return r
		},
	}
}
