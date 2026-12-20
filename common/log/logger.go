package log

import (
	"io"
	"log"
	"os"
	"strconv"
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

type generalLogger struct {
	creator WriterCreator
	buffer  chan Message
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
	return &generalLogger{
		creator: logWriterCreator,
		buffer:  make(chan Message, 128),
		access:  semaphore.New(1),
		done:    done.New(),
	}
}

func ReplaceWithSeverityLogger(serverity Severity) {
	w := CreateStdoutLogWriter()
	g := &generalLogger{
		creator: w,
		buffer:  make(chan Message, 128),
		access:  semaphore.New(1),
		done:    done.New(),
	}
	s := &serverityLogger{
		inner:    g,
		logLevel: serverity,
	}
	RegisterHandler(s)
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
		case msg := <-l.buffer:
			l.write(logger, msg)
			dataWritten = true
		case <-ticker.C:
			if !dataWritten {
				return
			}
			dataWritten = false
		}
	}
}

// write writes msg, after reporting the messages dropped since the last
// report, if any.
func (l *generalLogger) write(logger Writer, msg Message) {
	l.reportDropped(logger)
	logger.Write(msg.String() + platform.LineSeparator())
}

func (l *generalLogger) reportDropped(logger Writer) {
	if n := l.dropped.Swap(0); n > 0 {
		logger.Write("[Warning] " + strconv.FormatUint(n, 10) + " log messages dropped: logging cannot keep up" + platform.LineSeparator())
	}
}

// drain writes what is left in the buffer, without waiting for more.
func (l *generalLogger) drain(logger Writer) {
	for {
		select {
		case msg := <-l.buffer:
			l.write(logger, msg)
		default:
			l.reportDropped(logger)
			return
		}
	}
}

func (l *generalLogger) Handle(msg Message) {
	select {
	case l.buffer <- msg:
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

type consoleLogWriter struct {
	logger *log.Logger
}

func (w *consoleLogWriter) Write(s string) error {
	w.logger.Print(s)
	return nil
}

func (w *consoleLogWriter) Close() error {
	return nil
}

type fileLogWriter struct {
	file   *os.File
	logger *log.Logger
}

func (w *fileLogWriter) Write(s string) error {
	w.logger.Print(s)
	return nil
}

func (w *fileLogWriter) Close() error {
	return w.file.Close()
}

// CreateStdoutLogWriter returns a LogWriterCreator that creates LogWriter for stdout.
func CreateStdoutLogWriter() WriterCreator {
	return func() Writer {
		return &consoleLogWriter{
			logger: log.New(os.Stdout, "", log.Ldate|log.Ltime|log.Lmicroseconds),
		}
	}
}

// CreateStderrLogWriter returns a LogWriterCreator that creates LogWriter for stderr.
func CreateStderrLogWriter() WriterCreator {
	return func() Writer {
		return &consoleLogWriter{
			logger: log.New(os.Stderr, "", log.Ldate|log.Ltime|log.Lmicroseconds),
		}
	}
}

// CreateFileLogWriter returns a LogWriterCreator that creates LogWriter for the given file.
func CreateFileLogWriter(path string) (WriterCreator, error) {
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
		return &fileLogWriter{
			file:   file,
			logger: log.New(file, "", log.Ldate|log.Ltime|log.Lmicroseconds),
		}
	}, nil
}

func init() {
	RegisterHandler(NewLogger(CreateStdoutLogWriter()))
}
