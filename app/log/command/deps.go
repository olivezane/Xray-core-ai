package command

import "github.com/xtls/xray-core/app/log"

// Deps are what the logger service takes from the instance it runs in.
type Deps struct {
	// Logger is the instance's log handler, which the service restarts.
	Logger *log.Instance
}
