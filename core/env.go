package core

import (
	"os"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
)

// instanceEnv is the set of process environment variables an instance set,
// with what they were before. Closing it puts them back.
type instanceEnv struct {
	once  sync.Once
	prior map[string]*string // nil: the variable did not exist
}

// applyEnv sets vars in the process and returns what restores them. On error
// the variables already set stay set until the result is closed.
func applyEnv(vars map[string]string) (*instanceEnv, error) {
	e := &instanceEnv{prior: make(map[string]*string, len(vars))}
	for key, value := range vars {
		if old, ok := os.LookupEnv(key); ok {
			e.prior[key] = &old
		} else {
			e.prior[key] = nil
		}
		if err := os.Setenv(key, value); err != nil {
			return e, errors.New("failed to set ", key).Base(err)
		}
	}
	return e, nil
}

// Start implements common.Runnable.
func (*instanceEnv) Start() error { return nil }

// Close restores the variables and refreshes the settings read from them.
func (e *instanceEnv) Close() error {
	var errs []error
	e.once.Do(func() {
		if len(e.prior) == 0 {
			return
		}
		for key, old := range e.prior {
			if old == nil {
				errs = append(errs, os.Unsetenv(key))
			} else {
				errs = append(errs, os.Setenv(key, *old))
			}
		}
		errs = append(errs, platform.ReloadEnvSettings())
	})
	return errors.Combine(errs...)
}

// browserDialerComponent runs the browser dialer's HTTP server, if one is
// configured, while the instance runs, so that creating an instance to check
// a config starts no server.
type browserDialerComponent struct {
	running bool
}

func (c *browserDialerComponent) Start() error {
	c.running = true
	browser_dialer.Acquire()
	return nil
}

func (c *browserDialerComponent) Close() error {
	if c.running {
		c.running = false
		browser_dialer.Release()
	}
	return nil
}
