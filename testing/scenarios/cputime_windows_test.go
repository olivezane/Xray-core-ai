package scenarios

import (
	"syscall"
	"time"
)

// processCPUTime returns the user and kernel time this process has used.
func processCPUTime() time.Duration {
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(syscall.Handle(^uintptr(0)), &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	// Filetime counts 100 ns intervals.
	return time.Duration(kernel.Nanoseconds() + user.Nanoseconds())
}
