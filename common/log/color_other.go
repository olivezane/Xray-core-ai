//go:build !windows

package log

import "os"

func enableColor(*os.File) bool { return true }
