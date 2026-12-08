package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/websocket"
)

// apiError is the body of every error response: a stable code to branch on and
// a message to show.
type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Error: message, Code: code})
}

func notFound(w http.ResponseWriter, what, name string) {
	writeError(w, http.StatusNotFound, "not_found", what+" "+strconv.Quote(name)+" does not exist")
}

// interval reads ?interval=<ms>: the pace of a stream, 1s by default, at least
// 100ms.
func interval(r *http.Request) time.Duration {
	ms, err := strconv.Atoi(r.URL.Query().Get("interval"))
	if err != nil || ms <= 0 {
		return time.Second
	}
	return max(time.Duration(ms)*time.Millisecond, 100*time.Millisecond)
}

// wantsStream says whether the request asked for a stream: ?watch, or a
// WebSocket upgrade.
func wantsStream(r *http.Request) bool {
	if websocket.IsWebSocketUpgrade(r) {
		return true
	}
	v, ok := r.URL.Query()["watch"]
	return ok && (len(v) == 0 || v[0] != "false" && v[0] != "0")
}

// sink is where a stream writes: NDJSON over a chunked response, or WebSocket
// text messages.
type sink struct {
	ws      *websocket.Conn
	w       http.ResponseWriter
	flusher http.Flusher
	enc     *json.Encoder
}

// openStream starts a stream on the request. On failure the response has been
// written, and ok is false.
func (a *API) openStream(w http.ResponseWriter, r *http.Request) (*sink, context.Context, context.CancelFunc, bool) {
	ctx, cancelCtx := context.WithCancel(r.Context())
	// End the stream when the API closes, not only when the client leaves.
	stop := context.AfterFunc(a.ctx, cancelCtx)
	cancelAll := func() { stop(); cancelCtx() }

	if websocket.IsWebSocketUpgrade(r) {
		up := websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool {
				origin := r.Header.Get("Origin")
				return origin == "" || a.originAllowed(origin) || sameOrigin(r, origin)
			},
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			cancelAll()
			return nil, nil, nil, false // Upgrade wrote the error
		}
		// Reading is how a closed WebSocket is noticed.
		go func() {
			defer cancelCtx()
			for {
				if _, _, err := conn.NextReader(); err != nil {
					return
				}
			}
		}()
		context.AfterFunc(ctx, func() { _ = conn.Close() })
		return &sink{ws: conn}, ctx, cancelAll, true
	}

	flusher, canFlush := w.(http.Flusher)
	if !canFlush {
		cancelAll()
		writeError(w, http.StatusInternalServerError, "no_stream", "this connection cannot stream")
		return nil, nil, nil, false
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &sink{w: w, flusher: flusher, enc: enc}, ctx, cancelAll, true
}

func sameOrigin(r *http.Request, origin string) bool {
	return origin == "http://"+r.Host || origin == "https://"+r.Host
}

func (s *sink) send(v any) error {
	if s.ws != nil {
		_ = s.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return s.ws.WriteJSON(v)
	}
	if err := s.enc.Encode(v); err != nil {
		return err
	}
	s.flusher.Flush()
	return nil
}

// serveSnapshot answers a live resource: one snapshot, or one per interval
// when a stream was asked for.
func (a *API) serveSnapshot(w http.ResponseWriter, r *http.Request, snapshot func() any) {
	if !wantsStream(r) {
		writeJSON(w, http.StatusOK, snapshot())
		return
	}
	s, ctx, cancel, ok := a.openStream(w, r)
	if !ok {
		return
	}
	defer cancel()
	ticker := time.NewTicker(interval(r))
	defer ticker.Stop()
	for {
		if err := s.send(snapshot()); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
