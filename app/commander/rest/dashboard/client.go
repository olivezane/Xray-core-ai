package dashboard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// client calls the HTTP API in-process: the dashboard is one more user of the
// API, so it shows and does exactly what the API does.
type client struct {
	api    http.Handler
	secret string
}

// apiError is an error answer of the API.
type apiError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"error"`
}

func (e *apiError) Error() string { return e.Message }

type recorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(b)
}

func (c *client) request(ctx context.Context, method, path string, body []byte) *http.Request {
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, path, rd)
	if err != nil {
		panic(err) // the paths are built here and always parse
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

// do makes one call. An error answer returns its body too, since some carry
// more than the message (a failed DNS lookup says how it was attempted).
func (c *client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	rec := &recorder{header: http.Header{}}
	c.api.ServeHTTP(rec, c.request(ctx, method, path, body))
	if rec.code == 0 {
		rec.code = http.StatusOK
	}
	if rec.code >= 400 {
		e := &apiError{Status: rec.code}
		if json.Unmarshal(rec.body.Bytes(), e) != nil || e.Message == "" {
			e.Message = http.StatusText(rec.code)
		}
		return rec.body.Bytes(), e
	}
	return rec.body.Bytes(), nil
}

func (c *client) get(ctx context.Context, path string, out any) error {
	b, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// pipeWriter hands a streaming answer to a reader as it is written.
type pipeWriter struct {
	header http.Header
	w      *io.PipeWriter
}

func (p *pipeWriter) Header() http.Header         { return p.header }
func (p *pipeWriter) WriteHeader(int)             {}
func (p *pipeWriter) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeWriter) Flush()                      {}

// stream reads a ?watch stream line by line until it or ctx ends.
func (c *client) stream(ctx context.Context, path string, line func([]byte)) error {
	pr, pw := io.Pipe()
	go func() {
		c.api.ServeHTTP(&pipeWriter{header: http.Header{}, w: pw}, c.request(ctx, http.MethodGet, path, nil))
		_ = pw.Close()
	}()
	defer pr.Close()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line(sc.Bytes())
	}
	return sc.Err()
}

// The shapes of the API's answers, as far as the dashboard reads them.

type versionInfo struct {
	Version   string
	Go        string
	OS        string
	Arch      string
	StartedAt time.Time
}

type trafficInfo struct {
	Up, Down           int64
	UpTotal, DownTotal int64
	Connections        int
}

type memoryInfo struct {
	HeapInuse  uint64
	Sys        uint64
	Goroutines int
}

type connection struct {
	ID        uint64
	Start     time.Time
	Network   string
	Inbound   string
	Source    string
	User      string
	Target    string
	Host      string
	Protocol  string
	Outbound  string
	Balancer  string
	Rule      string
	RuleIndex int
	Upload    int64
	Download  int64

	UpSpeed, DownSpeed float64 `json:"-"`
}

type connectionList struct {
	UploadTotal   int64
	DownloadTotal int64
	Connections   []connection
}

type health struct {
	Alive     bool
	Delay     *int64
	LastError string
}

type outboundInfo struct {
	Tag         string
	Protocol    string
	Default     bool
	Health      *health
	Connections int
}

type inboundInfo struct {
	Tag         string
	Protocol    string
	Listen      string
	Port        string
	Users       *int64
	Connections int
}

type userInfo struct {
	Email string
	Level uint32
}

type balancerInfo struct {
	Tag       string
	Strategy  string
	Selectors []string
	Members   []string
	Principle []string
	Fallback  string
	Override  string
}

type ruleInfo struct {
	Index       int
	RuleTag     string
	OutboundTag string
	BalancerTag string
	Match       string
}

type routeInfo struct {
	Target   string
	Network  string
	Outbound string
	Default  bool
	Balancer string
	Rule     *ruleInfo
	Note     string
}

type dnsInfo struct {
	Name    string
	IPs     []string
	TTL     *uint32
	Hosts   []string
	Rules   []string
	Servers []string
	Error   string
}

type delayInfo struct {
	Tag   string
	Delay *int64
	Error string
}

type onlineIP struct {
	IP       string
	LastSeen time.Time
}

type logEntry struct {
	Time    time.Time
	Level   string
	Message string

	seq uint64
}
