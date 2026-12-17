package log_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/xtls/xray-core/app/log"
	clog "github.com/xtls/xray-core/common/log"
)

type recorder struct {
	mu     sync.Mutex
	lines  []string
	closed bool
}

func (r *recorder) Handle(msg clog.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, msg.String())
}

func (r *recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return nil
}

func (r *recorder) got(line string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.lines {
		if l == line {
			return true
		}
	}
	return false
}

// consoleRecorders makes every console log writer a new recorder and returns
// them in the order they were made.
func consoleRecorders(t *testing.T) *[]*recorder {
	t.Helper()
	var made []*recorder
	prev := log.HandlerCreators[log.LogType_Console]
	t.Cleanup(func() { log.HandlerCreators[log.LogType_Console] = prev })
	log.HandlerCreators[log.LogType_Console] = func(log.LogType, log.HandlerCreatorOptions) (clog.Handler, error) {
		r := &recorder{}
		made = append(made, r)
		return r, nil
	}
	return &made
}

func consoleConfig() *log.Config {
	return &log.Config{
		ErrorLogLevel: clog.Severity_Debug,
		ErrorLogType:  log.LogType_Console,
		AccessLogType: log.LogType_None,
	}
}

func record(line string) {
	clog.Record(&clog.GeneralMessage{Severity: clog.Severity_Warning, Content: line})
}

// processHandler stands for the handler the process logs to before any
// instance, and restores the real one when the test ends.
func processHandler(t *testing.T) *recorder {
	t.Helper()
	base := &recorder{}
	clog.RegisterHandler(base)
	t.Cleanup(func() { clog.RegisterHandler(clog.NewLogger(clog.CreateStdoutLogWriter())) })
	return base
}

func TestLoggerThatCannotStartKeepsCurrentHandler(t *testing.T) {
	base := processHandler(t)

	_, err := log.New(context.Background(), &log.Config{
		ErrorLogType: log.LogType_File,
		ErrorLogPath: filepath.Join(t.TempDir(), "missing", "dir", "error.log"),
	})
	if err == nil {
		t.Fatal("a logger writing into a missing directory started")
	}
	record("after the failed logger")
	if !base.got("[Warning] after the failed logger") {
		t.Fatal("a logger that failed to start replaced the process log handler")
	}
}

func TestClosedLoggerGivesHandlerBack(t *testing.T) {
	base := processHandler(t)
	writers := consoleRecorders(t)

	first, err := log.New(context.Background(), consoleConfig())
	if err != nil {
		t.Fatal(err)
	}
	second, err := log.New(context.Background(), consoleConfig())
	if err != nil {
		t.Fatal(err)
	}
	firstWriter, secondWriter := (*writers)[0], (*writers)[1]

	// The first instance closing while the second runs leaves the second.
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	record("second running")
	if !secondWriter.got("[Warning] second running") || firstWriter.got("[Warning] second running") {
		t.Fatal("closing the replaced logger took logging away from its successor")
	}

	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	record("all closed")
	if !base.got("[Warning] all closed") {
		t.Fatal("closing every logger did not give logging back to the process handler")
	}
}

func TestLoggerRestartReopensWriters(t *testing.T) {
	processHandler(t)
	writers := consoleRecorders(t)

	logger, err := log.New(context.Background(), consoleConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	if err := logger.Restart(); err != nil {
		t.Fatal(err)
	}
	if len(*writers) != 2 {
		t.Fatalf("restart opened %d writers in all, want 2", len(*writers))
	}
	old, reopened := (*writers)[0], (*writers)[1]
	if !old.closed {
		t.Fatal("restart left the old writer open")
	}
	record("after restart")
	if !reopened.got("[Warning] after restart") {
		t.Fatal("the restarted logger is no longer the process log handler")
	}
}
