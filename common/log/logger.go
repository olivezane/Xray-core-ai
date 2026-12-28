package log

import (
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/signal/semaphore"
)

// Writer is the interface for writing logs.
type Writer interface {
	Write(string) error
	io.Closer
}

// WriterCreator is a function to create LogWriters.
type WriterCreator func() Writer

// messageWriter is a Writer that puts a message into a line by itself, with
// the time and the colors that suit where it goes. The writers of this package
// are; any other gets the text of the message only.
type messageWriter interface {
	Writer
	writeMessage(at time.Time, msg Message) error
}

// entry is a message, and when it was logged. It is written later.
type entry struct {
	at  time.Time
	msg Message
}

type generalLogger struct {
	creator WriterCreator
	buffer  chan entry
	access  *semaphore.Instance
	done    *done.Instance
	// dropped counts messages dropped because buffer was full, since the
	// last report.
	dropped atomic.Uint64
}

type serverityLogger struct {
	inner    *generalLogger
	logLevel Severity
}

// NewLogger returns a generic log handler that can handle all type of messages.
func NewLogger(logWriterCreator WriterCreator) Handler {
	return newGeneralLogger(logWriterCreator)
}

func newGeneralLogger(logWriterCreator WriterCreator) *generalLogger {
	return &generalLogger{
		creator: logWriterCreator,
		buffer:  make(chan entry, 128),
		access:  semaphore.New(1),
		done:    done.New(),
	}
}

func ReplaceWithSeverityLogger(serverity Severity) {
	RegisterHandler(&serverityLogger{
		inner:    newGeneralLogger(CreateStderrLogWriter()),
		logLevel: serverity,
	})
}

func (l *serverityLogger) Handle(msg Message) {
	switch msg := msg.(type) {
	case *GeneralMessage:
		if msg.Severity <= l.logLevel {
			l.inner.Handle(msg)
		}
	default:
		l.inner.Handle(msg)
	}
}

func (l *serverityLogger) Severity() Severity {
	return l.logLevel
}

func (l *serverityLogger) Close() error {
	return l.inner.Close()
}

func (l *generalLogger) run() {
	defer l.access.Signal()

	dataWritten := false
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	logger := l.creator()
	if logger == nil {
		return
	}
	defer logger.Close()

	for {
		select {
		case <-l.done.Wait():
			l.drain(logger)
			return
		case e := <-l.buffer:
			l.write(logger, e)
			dataWritten = true
		case <-ticker.C:
			if !dataWritten {
				return
			}
			dataWritten = false
		}
	}
}

// write writes e, after reporting the messages dropped since the last report,
// if any.
func (l *generalLogger) write(logger Writer, e entry) {
	l.reportDropped(logger)
	writeEntry(logger, e)
}

func writeEntry(logger Writer, e entry) {
	if w, ok := logger.(messageWriter); ok {
		w.writeMessage(e.at, e.msg)
		return
	}
	logger.Write(e.msg.String() + platform.LineSeparator())
}

func (l *generalLogger) reportDropped(logger Writer) {
	if n := l.dropped.Swap(0); n > 0 {
		writeEntry(logger, entry{at: time.Now(), msg: &GeneralMessage{
			Severity: Severity_Warning,
			Content:  strconv.FormatUint(n, 10) + " log messages dropped: logging cannot keep up",
		}})
	}
}

// drain writes what is left in the buffer, without waiting for more.
func (l *generalLogger) drain(logger Writer) {
	for {
		select {
		case e := <-l.buffer:
			l.write(logger, e)
		default:
			l.reportDropped(logger)
			return
		}
	}
}

func (l *generalLogger) Handle(msg Message) {
	select {
	case l.buffer <- entry{at: time.Now(), msg: msg}:
	default:
		l.dropped.Add(1)
	}

	select {
	case <-l.access.Wait():
		go l.run()
	default:
	}
}

// Close stops the logger. It waits, at most a second, for what is buffered
// to be written.
func (l *generalLogger) Close() error {
	err := l.done.Close()
	timeout := time.After(time.Second)
	select {
	case <-l.access.Wait():
		if len(l.buffer) == 0 {
			l.access.Signal()
			break
		}
		// Nothing is writing, but messages are left: write them, within
		// the same bound. run gives the permit back.
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			l.run()
		}()
		select {
		case <-finished:
		case <-timeout:
		}
	case <-timeout:
	}
	return err
}

// WriterOption changes how the writers of this package write.
type WriterOption func(*lineWriter)

// WithoutTimestamp leaves the time out of the lines, for where they go to
// something that adds its own.
func WithoutTimestamp() WriterOption {
	return func(w *lineWriter) { w.timestamp = false }
}

// lineWriter writes each message as a line of its own to a file or console.
type lineWriter struct {
	file      *os.File
	owned     bool // Close closes file
	timestamp bool
	color     bool
}

func newLineWriter(file *os.File, options []WriterOption) *lineWriter {
	w := &lineWriter{file: file, timestamp: true}
	for _, option := range options {
		option(w)
	}
	return w
}

// timestampFormat is that of the package log with Ldate, Ltime and
// Lmicroseconds, which tools that read the log know.
const timestampFormat = "2006/01/02 15:04:05.000000 "

func (w *lineWriter) writeLine(at time.Time, text string) error {
	line := make([]byte, 0, len(timestampFormat)+len(text)+2)
	if w.timestamp {
		line = at.AppendFormat(line, timestampFormat)
	}
	line = append(line, text...)
	if !strings.HasSuffix(text, "\n") {
		line = append(line, platform.LineSeparator()...)
	}
	_, err := w.file.Write(line)
	return err
}

func (w *lineWriter) writeMessage(at time.Time, msg Message) error {
	if w.color {
		if m, ok := msg.(ColorMessage); ok {
			return w.writeLine(at, m.ColorString())
		}
	}
	return w.writeLine(at, msg.String())
}

func (w *lineWriter) Write(s string) error {
	return w.writeLine(time.Now(), s)
}

func (w *lineWriter) Close() error {
	if !w.owned {
		return nil
	}
	return w.file.Close()
}

func createConsoleLogWriter(console *os.File, options []WriterOption) WriterCreator {
	color := supportsColor(console)
	return func() Writer {
		w := newLineWriter(console, options)
		w.color = color
		return w
	}
}

// CreateStdoutLogWriter returns a LogWriterCreator that creates LogWriter for stdout.
func CreateStdoutLogWriter(options ...WriterOption) WriterCreator {
	return createConsoleLogWriter(os.Stdout, options)
}

// CreateStderrLogWriter returns a LogWriterCreator that creates LogWriter for stderr.
func CreateStderrLogWriter(options ...WriterOption) WriterCreator {
	return createConsoleLogWriter(os.Stderr, options)
}

// CreateFileLogWriter returns a LogWriterCreator that creates LogWriter for the given file.
func CreateFileLogWriter(path string, options ...WriterOption) (WriterCreator, error) {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	file.Close()
	return func() Writer {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return nil
		}
		w := newLineWriter(file, options)
		w.owned = true
		return w
	}, nil
}

func init() {
	RegisterHandler(NewLogger(CreateStdoutLogWriter()))
}
