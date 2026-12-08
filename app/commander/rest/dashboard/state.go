package dashboard

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

// What the dashboard keeps between requests: the traffic history behind the
// chart, the last connection snapshot (speeds are the difference of two), the
// latest delay tests and a log backlog. It all starts with the first page that
// is opened, so an instance nobody watches pays nothing for it.

type sample struct {
	T        time.Time
	Up, Down int64
}

type trafficHistory struct {
	mu      sync.Mutex
	samples []sample
	latest  trafficInfo
}

const historyLength = 150 // seconds kept; the chart shows the last 120

func (h *trafficHistory) add(t trafficInfo) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.latest = t
	h.samples = append(h.samples, sample{T: time.Now(), Up: t.Up, Down: t.Down})
	if len(h.samples) > historyLength {
		h.samples = append(h.samples[:0], h.samples[len(h.samples)-historyLength:]...)
	}
}

func (h *trafficHistory) get() ([]sample, trafficInfo) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]sample(nil), h.samples...), h.latest
}

func (d *Dashboard) sampleTraffic(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		var t trafficInfo
		if d.api.get(ctx, "/traffic", &t) == nil {
			d.traffic.add(t)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// connSampler turns successive connection snapshots into speeds. Every viewer
// shares one snapshot per second.
type connSampler struct {
	mu    sync.Mutex
	at    time.Time
	stale bool
	prev  map[uint64]connection
	list  connectionList
}

// invalidate makes the next read take a new snapshot: some were closed.
func (s *connSampler) invalidate() {
	s.mu.Lock()
	s.stale = true
	s.mu.Unlock()
}

func (d *Dashboard) connections(ctx context.Context) (connectionList, error) {
	s := &d.conns
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stale && time.Since(s.at) < 900*time.Millisecond {
		return s.list, nil
	}
	s.stale = false
	var list connectionList
	if err := d.api.get(ctx, "/connections", &list); err != nil {
		return connectionList{}, err
	}
	now := time.Now()
	dt := now.Sub(s.at).Seconds()
	if dt < 0.5 {
		// Too soon after the last snapshot to measure (some connections were
		// just closed): keep the speeds it measured, and measure from it later.
		for i := range list.Connections {
			c := &list.Connections[i]
			if p, ok := s.prev[c.ID]; ok {
				c.UpSpeed, c.DownSpeed = p.UpSpeed, p.DownSpeed
			}
		}
		s.list = list
		return list, nil
	}
	next := make(map[uint64]connection, len(list.Connections))
	for i := range list.Connections {
		c := &list.Connections[i]
		if p, ok := s.prev[c.ID]; ok && dt < 30 {
			c.UpSpeed = max(0, float64(c.Upload-p.Upload)/dt)
			c.DownSpeed = max(0, float64(c.Download-p.Download)/dt)
		}
		next[c.ID] = *c
	}
	s.prev, s.at, s.list = next, now, list
	return list, nil
}

// probe is the result of one delay test.
type probe struct {
	Delay int64
	Err   string
}

type probes struct {
	mu sync.Mutex
	m  map[string]probe
}

func (p *probes) set(key string, v probe) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]probe{}
	}
	p.m[key] = v
}

func (p *probes) get(key string) (probe, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.m[key]
	return v, ok
}

// logRing keeps the latest lines, numbered so that a page can ask for what is
// new since the last line it has.
type logRing struct {
	mu      sync.Mutex
	entries []logEntry
	seq     uint64
}

const logLength = 2000

func (l *logRing) add(e logEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.seq = l.seq
	l.entries = append(l.entries, e)
	if len(l.entries) > logLength {
		l.entries = append(l.entries[:0], l.entries[len(l.entries)-logLength:]...)
	}
}

// since returns the lines after seq, and the number of the last line.
func (l *logRing) since(seq uint64) ([]logEntry, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []logEntry
	for _, e := range l.entries {
		if e.seq > seq {
			out = append(out, e)
		}
	}
	return out, l.seq
}

func (d *Dashboard) followLogs(ctx context.Context) {
	var backlog []logEntry
	if d.api.get(ctx, "/logs?level=debug", &backlog) == nil {
		for _, e := range backlog {
			d.logs.add(e)
		}
	}
	for ctx.Err() == nil {
		_ = d.api.stream(ctx, "/logs?watch&level=debug", func(line []byte) {
			var e logEntry
			if json.Unmarshal(line, &e) == nil && e.Level != "" {
				d.logs.add(e)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

var levelRank = map[string]int{"error": 1, "warning": 2, "info": 3, "debug": 4}

// shownAt says whether a line is shown at a level, the way the API filters:
// access and DNS lines show at info and debug.
func shownAt(e logEntry, level string) bool {
	want, ok := levelRank[level]
	if !ok {
		return true
	}
	if have, ok := levelRank[e.Level]; ok {
		return have <= want
	}
	return want >= levelRank["info"]
}
