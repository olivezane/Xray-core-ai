//go:build !unix && !windows

package scenarios

import "time"

func processCPUTime() time.Duration { return 0 }
