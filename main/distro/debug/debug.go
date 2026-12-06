package debug

import (
	"net/http"
	"time"
)

func init() {
	// The debug listener is opt-in through the debug build tag, but even a pprof
	// endpoint must not let a client hold a header read open forever.
	server := &http.Server{
		Addr:              ":6060",
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = server.ListenAndServe()
	}()
}
