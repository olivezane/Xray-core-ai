package log_test

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/common/log"
)

func TestFileLogger(t *testing.T) {
	f, err := os.CreateTemp("", "vtest")
	common.Must(err)
	path := f.Name()
	common.Must(f.Close())
	defer os.Remove(path)

	creator, err := CreateFileLogWriter(path)
	common.Must(err)

	handler := NewLogger(creator)
	handler.Handle(&GeneralMessage{Content: "Test Log"})
	time.Sleep(2 * time.Second)

	common.Must(common.Close(handler))

	f, err = os.Open(path)
	common.Must(err)
	defer f.Close()

	b, err := buf.ReadAllToBytes(f)
	common.Must(err)
	if !strings.Contains(string(b), "Test Log") {
		t.Fatal("Expect log text contains 'Test Log', but actually: ", string(b))
	}
}

// memoryWriter keeps what is written. If gate is set, the first Write waits
// for it to close.
type memoryWriter struct {
	mu    sync.Mutex
	lines []string
	gate  chan struct{}
	once  sync.Once
}

func (w *memoryWriter) Write(s string) error {
	if w.gate != nil {
		w.once.Do(func() { <-w.gate })
	}
	w.mu.Lock()
	w.lines = append(w.lines, strings.TrimRight(s, "\r\n"))
	w.mu.Unlock()
	return nil
}

func (w *memoryWriter) Close() error { return nil }

func (w *memoryWriter) written() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.lines...)
}

func (w *memoryWriter) creator() WriterCreator {
	return func() Writer { return w }
}

var dropLine = regexp.MustCompile(`^\[Warning\] (\d+) log messages dropped: logging cannot keep up$`)

func TestLoggerReportsDrops(t *testing.T) {
	w := &memoryWriter{gate: make(chan struct{})}
	handler := NewLogger(w.creator())
	for i := 0; i < 300; i++ {
		handler.Handle(&GeneralMessage{Content: i})
	}
	close(w.gate)
	common.Must(common.Close(handler))

	reports, dropped, messages := 0, 0, 0
	for _, line := range w.written() {
		if m := dropLine.FindStringSubmatch(line); m != nil {
			reports++
			n, _ := strconv.Atoi(m[1])
			dropped += n
		} else {
			messages++
		}
	}
	// Drops can come in more than one spell (before the writer starts and
	// while it is stuck), each reported once; none may go unaccounted for.
	if reports == 0 || dropped+messages != 300 {
		t.Errorf("%d drop reports, %d dropped + %d written; want a report and a total of 300", reports, dropped, messages)
	}
}

func TestLoggerFlushesOnClose(t *testing.T) {
	w := &memoryWriter{}
	handler := NewLogger(w.creator())
	for i := 0; i < 100; i++ {
		handler.Handle(&GeneralMessage{Content: i})
	}
	common.Must(common.Close(handler))

	lines := w.written()
	if len(lines) != 100 {
		t.Fatalf("%d lines written before Close returned, want 100", len(lines))
	}
	for i, line := range lines {
		if want := fmt.Sprintf("[Unknown] %d", i); line != want {
			t.Fatalf("line %d = %q, want %q", i, line, want)
		}
	}
}

func TestLoggerCloseIdle(t *testing.T) {
	handler := NewLogger((&memoryWriter{}).creator())
	start := time.Now()
	common.Must(common.Close(handler))
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("Close of an idle logger took %v", d)
	}
}

func TestLoggerHandleAfterClose(t *testing.T) {
	handler := NewLogger((&memoryWriter{}).creator())
	common.Must(common.Close(handler))
	start := time.Now()
	handler.Handle(&GeneralMessage{Content: "late"})
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("Handle after Close took %v", d)
	}
}
