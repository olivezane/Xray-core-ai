package log

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/signal/semaphore"
)

type stuckWriter struct{ block chan struct{} }

func (w stuckWriter) Write(string) error { <-w.block; return nil }
func (w stuckWriter) Close() error       { return nil }

// Messages are buffered but no writer goroutine runs (it left after being
// idle before they arrived), and the writer is stuck: Close still returns
// within its one-second bound.
func TestCloseBoundedWhenWriterStuck(t *testing.T) {
	w := stuckWriter{block: make(chan struct{})}
	defer close(w.block)
	l := &generalLogger{
		creator: func() Writer { return w },
		buffer:  make(chan entry, 128),
		access:  semaphore.New(1),
		done:    done.New(),
	}
	l.buffer <- entry{msg: &GeneralMessage{Content: "stranded"}}

	returned := make(chan struct{})
	go func() {
		l.Close()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return within its bound")
	}
}

// A line has the time its message was logged at, not that at which the writer
// got to it.
func TestLineHasTimeOfMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	creator, err := CreateFileLogWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	open := make(chan struct{})
	l := newGeneralLogger(func() Writer {
		<-open // a slow start
		return creator()
	})
	before := time.Now()
	l.Handle(&GeneralMessage{Severity: Severity_Info, Content: "a"})
	after := time.Now()
	time.Sleep(50 * time.Millisecond)
	close(open)
	l.Close()

	line, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stamp, rest := string(line[:len(timestampFormat)]), string(line[len(timestampFormat):])
	at, err := time.ParseInLocation(timestampFormat, stamp, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if at.Before(before.Truncate(time.Microsecond)) || at.After(after) {
		t.Errorf("line of %v, message logged between %v and %v", at, before, after)
	}
	if rest != "[Info] a"+platform.LineSeparator() {
		t.Errorf("wrote %q", rest)
	}
}

func TestLineColors(t *testing.T) {
	msg := &GeneralMessage{Severity: Severity_Error, ID: 24, Content: "a"}
	for _, tc := range []struct {
		color bool
		msg   Message
		want  string
	}{
		{false, msg, "[Error] [24 0ms] a"},
		{true, msg, "[\x1b[31mError\x1b[0m] [\x1b[38;5;32m24\x1b[0m 0ms] a"},
		{true, &DNSLog{Server: "s", Domain: "d", Status: DNSQueried}, "s got answer: d -> []"}, // has no colors
	} {
		f, err := os.Create(filepath.Join(t.TempDir(), "log"))
		if err != nil {
			t.Fatal(err)
		}
		w := newLineWriter(f, []WriterOption{WithoutTimestamp()})
		w.color = tc.color
		w.writeMessage(time.Now(), tc.msg)
		f.Close()
		if got, _ := os.ReadFile(f.Name()); string(got) != tc.want+platform.LineSeparator() {
			t.Errorf("wrote %q, want %q", got, tc.want)
		}
	}
}

func TestNoColorOffTerminal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if supportsColor(f) {
		t.Error("a file is written in color")
	}
}

func TestWriteElapsed(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                             "0ms",
		999*time.Millisecond + 999999: "999ms",
		1050 * time.Millisecond:       "1.05s",
		59*time.Second + 999999999:    "59.99s",
		time.Minute + 5*time.Second:   "1m05s",
		26*time.Hour + 5*time.Minute:  "26h05m",
		time.Hour - 1:                 "59m59s",
	} {
		var b strings.Builder
		writeElapsed(&b, d)
		if b.String() != want {
			t.Errorf("%v is written %q, want %q", d, b.String(), want)
		}
	}
}

func TestCloseHandlers(t *testing.T) {
	paths := []string{filepath.Join(t.TempDir(), "base"), filepath.Join(t.TempDir(), "pushed")}
	var loggers []Handler
	for _, path := range paths {
		creator, err := CreateFileLogWriter(path)
		if err != nil {
			t.Fatal(err)
		}
		loggers = append(loggers, NewLogger(creator))
	}
	t.Cleanup(func() { RegisterHandler(NewLogger(CreateStdoutLogWriter())) })
	RegisterHandler(loggers[0])
	Record(&GeneralMessage{Content: "a"})
	PushHandler(loggers[1])
	Record(&GeneralMessage{Content: "b"})
	CloseHandlers()
	for i, want := range []string{"[Unknown] a", "[Unknown] b"} {
		if got, _ := os.ReadFile(paths[i]); !strings.Contains(string(got), want) {
			t.Errorf("%q left unwritten: %q", want, got)
		}
	}
}
