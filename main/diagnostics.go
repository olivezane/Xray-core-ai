package main

import (
	"log"
	"net/http"
	"net/http/pprof"
	"time"

	"github.com/xtls/xray-core/common/platform"
)

// profileAddr is where serveDiagnostics listens when it is enabled. Loopback
// only: a heap profile carries the contents of process memory.
const profileAddr = "127.0.0.1:6060"

// serveDiagnostics exposes runtime profiling over HTTP when XRAY_PROFILE is set
// (or the dotted xray.profile form). It stays out of the way otherwise: the
// server runs on a daemon goroutine and the binary behaves the same without it.
//
// The handlers are registered on a private mux, so enabling the profile does not
// also publish them on the default mux that other code may share. There is no
// write timeout: a CPU profile is generated while the request is open.
func serveDiagnostics() {
	if platform.NewEnvFlag("xray.profile").GetValue(func() string { return "" }) == "" {
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	server := &http.Server{
		Addr:              profileAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Println("Serving pprof on http://" + profileAddr + "/debug/pprof/")
		if err := server.ListenAndServe(); err != nil {
			log.Println("pprof server stopped:", err)
		}
	}()
}
