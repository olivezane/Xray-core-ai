package rest

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

func (a *API) getVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   core.Version(),
		"statement": core.VersionStatement()[0],
		"go":        runtime.Version(),
		"os":        runtime.GOOS,
		"arch":      runtime.GOARCH,
		"startedAt": a.started.UTC().Format(time.RFC3339),
		"uptime":    int64(time.Since(a.started).Seconds()),
	})
}

type memoryView struct {
	// HeapInuse is the memory the heap holds for live and not yet swept objects.
	HeapInuse uint64 `json:"heapInuse"`
	// Sys is what the process obtained from the OS for the Go runtime.
	Sys        uint64 `json:"sys"`
	Goroutines int    `json:"goroutines"`
	GCCycles   uint32 `json:"gcCycles"`
}

func (a *API) getMemory(w http.ResponseWriter, r *http.Request) {
	a.serveSnapshot(w, r, func() any {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return memoryView{
			HeapInuse:  m.HeapInuse,
			Sys:        m.Sys,
			Goroutines: runtime.NumGoroutine(),
			GCCycles:   m.NumGC,
		}
	})
}

type trafficView struct {
	// Up and Down are bytes per second over the last second.
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
	// UpTotal and DownTotal are the bytes moved since the API started.
	UpTotal     int64 `json:"upTotal"`
	DownTotal   int64 `json:"downTotal"`
	Connections int   `json:"connections"`
}

// trafficSampler turns the dispatcher's byte totals into a rate, once a second.
type trafficSampler struct {
	ft routing.FlowTracker

	mu   sync.Mutex
	last trafficView
}

func newTrafficSampler(ctx context.Context, ft routing.FlowTracker) *trafficSampler {
	s := &trafficSampler{ft: ft}
	if ft == nil {
		return s
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		prevUp, prevDown := ft.FlowTotals()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			up, down := ft.FlowTotals()
			s.mu.Lock()
			s.last = trafficView{Up: up - prevUp, Down: down - prevDown, UpTotal: up, DownTotal: down}
			s.mu.Unlock()
			prevUp, prevDown = up, down
		}
	}()
	return s
}

func (s *trafficSampler) now() trafficView {
	s.mu.Lock()
	v := s.last
	s.mu.Unlock()
	if s.ft != nil {
		v.UpTotal, v.DownTotal = s.ft.FlowTotals()
		v.Connections = len(s.ft.Flows())
	}
	return v
}

func (a *API) getTraffic(w http.ResponseWriter, r *http.Request) {
	a.serveSnapshot(w, r, func() any { return a.traffic.now() })
}

// logEntry is one log line. Level is error, warning, info or debug for the
// application log, and access or dns for the access and DNS logs.
type logEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

var levelRank = map[string]int{"error": 1, "warning": 2, "info": 3, "debug": 4}

// passes says whether an entry is shown at the given level. Access and DNS
// lines are shown at every level but "error" and "warning".
func (e *logEntry) passes(level string) bool {
	want, ok := levelRank[level]
	if !ok {
		return true
	}
	if have, ok := levelRank[e.Level]; ok {
		return have <= want
	}
	return want >= levelRank["info"]
}

func toLogEntry(msg log.Message) logEntry {
	e := logEntry{Time: time.Now(), Message: msg.String()}
	switch m := msg.(type) {
	case *log.GeneralMessage:
		e.Level = strings.ToLower(m.Severity.String())
		e.Message = strings.TrimPrefix(e.Message, "["+m.Severity.String()+"] ")
	case *log.AccessMessage:
		e.Level = "access"
	case *log.DNSLog:
		e.Level = "dns"
	default:
		e.Level = "info"
	}
	return e
}

// logBuffer keeps the latest lines, so that a client that connects after
// something happened can still read about it, and fans new lines out to the
// streams.
type logBuffer struct {
	mu    sync.Mutex
	ring  []logEntry
	next  int
	full  bool
	watch map[chan logEntry]struct{}
}

func newLogBuffer(ctx context.Context, size int) *logBuffer {
	b := &logBuffer{ring: make([]logEntry, size), watch: map[chan logEntry]struct{}{}}
	unsubscribe := log.Subscribe(b.add)
	context.AfterFunc(ctx, unsubscribe)
	return b
}

func (b *logBuffer) add(msg log.Message) {
	e := toLogEntry(msg)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ring[b.next] = e
	b.next = (b.next + 1) % len(b.ring)
	if b.next == 0 {
		b.full = true
	}
	for ch := range b.watch {
		select {
		case ch <- e:
		default: // a slow client misses lines rather than slowing the logger
		}
	}
}

func (b *logBuffer) recent() []logEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.full {
		return append([]logEntry(nil), b.ring[:b.next]...)
	}
	return append(append([]logEntry(nil), b.ring[b.next:]...), b.ring[:b.next]...)
}

func (b *logBuffer) subscribe() (<-chan logEntry, func()) {
	ch := make(chan logEntry, 256)
	b.mu.Lock()
	b.watch[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.watch, ch)
		b.mu.Unlock()
	}
}

// getLogs returns the latest lines, or streams new ones with ?watch. ?level
// filters: error, warning, info (the default, with access and DNS lines) or
// debug. Lines below the configured loglevel are never produced.
func (a *API) getLogs(w http.ResponseWriter, r *http.Request) {
	level := strings.ToLower(r.URL.Query().Get("level"))
	if level == "" {
		level = "info"
	}
	if _, ok := levelRank[level]; !ok {
		writeError(w, http.StatusBadRequest, "bad_level", "level must be error, warning, info or debug")
		return
	}
	if !wantsStream(r) {
		entries := make([]logEntry, 0, 64)
		for _, e := range a.logs.recent() {
			if e.passes(level) {
				entries = append(entries, e)
			}
		}
		writeJSON(w, http.StatusOK, entries)
		return
	}
	ch, unsubscribe := a.logs.subscribe()
	defer unsubscribe()
	s, ctx, cancel, ok := a.openStream(w, r)
	if !ok {
		return
	}
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-ch:
			if !e.passes(level) {
				continue
			}
			if err := s.send(e); err != nil {
				return
			}
		}
	}
}
