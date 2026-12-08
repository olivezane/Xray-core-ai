package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFormat(t *testing.T) {
	for n, want := range map[float64]string{0: "0 B", 1023: "1023 B", 1024: "1 KB", 1536: "1.5 KB", 10 * 1024 * 1024: "10 MB", 123.4 * 1024 * 1024: "123 MB"} {
		if got := formatBytes(n); got != want {
			t.Errorf("formatBytes(%v) = %q, want %q", n, got, want)
		}
	}
	for d, want := range map[time.Duration]string{5 * time.Second: "5s", 65 * time.Second: "1m 5s", 2*time.Hour + 3*time.Minute: "2h 3m", 50 * time.Hour: "2d 2h"} {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%v) = %q, want %q", d, got, want)
		}
	}
	if got := formatCount(1234567); got != "1,234,567" {
		t.Errorf("formatCount = %q", got)
	}
}

func TestNiceScale(t *testing.T) {
	for _, peak := range []float64{0, 1, 700, 1024, 3000, 117 * 1024, 5.5 * 1024 * 1024} {
		top, ticks := niceScale(peak)
		if top < peak || len(ticks) < 2 || len(ticks) > 5 || ticks[0] != 0 || ticks[len(ticks)-1] != top {
			t.Errorf("niceScale(%v) = %v, %v", peak, top, ticks)
		}
	}
}

func TestConnectionSort(t *testing.T) {
	view := func(query string) connView {
		return connViewOf(httptest.NewRequest(http.MethodGet, "/part/connections?"+query, nil))
	}
	if v := view(""); v.by != "start" || v.dir != "asc" {
		t.Errorf("default sort: %+v", v)
	}
	if v := view("by=host&dir=asc&click=host"); v.by != "host" || v.dir != "desc" {
		t.Errorf("a second click turns the order around: %+v", v)
	}
	if v := view("by=host&dir=asc&click=down"); v.by != "down" || v.dir != "desc" {
		t.Errorf("a speed sorts high to low first: %+v", v)
	}
	list := []connection{{ID: 1, Host: "b.example", DownSpeed: 5}, {ID: 2, Host: "a.example", User: "alice", DownSpeed: 9}}
	if got := view("by=down&dir=desc").apply(list); got[0].ID != 2 {
		t.Errorf("sorted by speed: %v", got)
	}
	if got := view("q=ALICE").apply(list); len(got) != 1 || got[0].ID != 2 {
		t.Errorf("filtered by user: %v", got)
	}
}

func TestEventHeader(t *testing.T) {
	w := httptest.NewRecorder()
	done(w, "已关闭 2 条连接 🙂")
	h := w.Header().Get(eventHeader)
	for _, r := range h {
		if r >= 0x80 {
			t.Fatalf("the header is not ASCII: %q", h)
		}
	}
	var ev struct{ Kind, Message string }
	if err := json.Unmarshal([]byte(h), &ev); err != nil || ev.Kind != "done" || ev.Message != "已关闭 2 条连接 🙂" {
		t.Errorf("event %q: %+v, %v", h, ev, err)
	}
	if w.Code != http.StatusNoContent {
		t.Errorf("done answers %d", w.Code)
	}
}

func TestLogLevels(t *testing.T) {
	cases := []struct {
		entry, level string
		shown        bool
	}{
		{"error", "warning", true}, {"debug", "info", false}, {"access", "info", true}, {"access", "warning", false},
	}
	for _, c := range cases {
		if got := shownAt(logEntry{Level: c.entry}, c.level); got != c.shown {
			t.Errorf("a %s line at %s: %v", c.entry, c.level, got)
		}
	}
	var ring logRing
	for i := range logLength + 10 {
		ring.add(logEntry{Message: strings.Repeat("x", i%3)})
	}
	all, last := ring.since(0)
	if len(all) != logLength || last != logLength+10 {
		t.Errorf("ring keeps %d lines, last %d", len(all), last)
	}
	if newer, _ := ring.since(last - 2); len(newer) != 2 {
		t.Errorf("lines since: %d", len(newer))
	}
}
