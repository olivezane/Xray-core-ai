package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
)

// shutdownTimeout bounds the whole teardown. A feature that cannot close in this
// window is treated as a defect worth reporting rather than a reason to keep the
// process alive: a proxy that hangs on SIGTERM never restarts.
const shutdownTimeout = 10 * time.Second

// waitForShutdown blocks until the process is asked to stop and then closes the
// server, returning the exit code to use.
//
// Instance.Close stops the features in reverse start order, so the handlers that
// accept connections go down before the dispatcher they hand them to. That phase
// is bounded by shutdownTimeout, and a second signal skips the wait entirely,
// which is the only way out if one cleanup is wedged in a syscall.
func waitForShutdown(server core.Server) int {
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)

	sig := <-signals
	errors.LogInfo(context.Background(), "received ", sig, ", shutting down")

	// A second signal is the operator insisting.
	go func() {
		fmt.Fprintln(os.Stderr, "received", <-signals, "while shutting down, exiting immediately")
		os.Exit(1)
	}()

	done := make(chan error, 1)
	go func() {
		done <- server.Close()
	}()

	select {
	case err := <-done:
		if err != nil {
			fmt.Fprintln(os.Stderr, "failed to close the server cleanly:", err)
			return 1
		}
		return 0
	case <-time.After(shutdownTimeout):
		fmt.Fprintln(os.Stderr, "shutdown timed out after", shutdownTimeout)
		return 1
	}
}
