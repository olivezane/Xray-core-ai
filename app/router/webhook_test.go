package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func webhookRoutingContext() routing.Context {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.com"), 80),
	}})
	return routing_session.AsRoutingContext(ctx)
}

func TestWebhookSlowServerBoundsGoroutines(t *testing.T) {
	release := make(chan struct{})
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)

	h, err := NewWebhookNotifier(context.Background(), &WebhookConfig{Url: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	ctx := webhookRoutingContext()
	const events = 5000
	for range events {
		h.Fire(ctx, "out")
	}
	// Workers, plus both ends of their HTTP connections (the server runs in
	// this process), but nothing per event.
	if grown := runtime.NumGoroutine() - before; grown > 64 {
		t.Fatalf("%d goroutines for %d events against a stalled server", grown, events)
	}
	if h.Dropped() == 0 {
		t.Fatal("no event was dropped with a stalled server and a bounded queue")
	}
	if dropped := h.Dropped(); dropped > events-webhookQueueSize {
		t.Fatalf("dropped %d of %d events, the queue held fewer than %d", dropped, events, webhookQueueSize)
	}

	closed := make(chan struct{})
	go func() {
		h.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return with requests in flight")
	}
	if n := received.Load(); n > webhookWorkers {
		t.Fatalf("%d requests in flight, more than %d workers", n, webhookWorkers)
	}
}

func TestWebhookDeliversEvents(t *testing.T) {
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
	}))
	defer server.Close()

	h, err := NewWebhookNotifier(context.Background(), &WebhookConfig{Url: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx := webhookRoutingContext()
	for range 10 {
		h.Fire(ctx, "out")
	}
	deadline := time.Now().Add(10 * time.Second)
	for received.Load() < 10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := received.Load(); n != 10 {
		t.Fatalf("server received %d of 10 events", n)
	}
}

func TestWebhookConcurrentFireAndClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	for range 20 {
		h, err := NewWebhookNotifier(context.Background(), &WebhookConfig{Url: server.URL})
		if err != nil {
			t.Fatal(err)
		}
		ctx := webhookRoutingContext()
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 50 {
					h.Fire(ctx, "out")
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.Close()
		}()
		wg.Wait()
		h.Close()
		h.Fire(ctx, "out") // after Close: ignored
	}
}
