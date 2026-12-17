package router

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/utils"
)

func ptr[T any](v T) *T { return &v }

type event struct {
	Email          *string `json:"email"`
	Level          *uint32 `json:"level"`
	Protocol       *string `json:"protocol"`
	Network        *string `json:"network"`
	Source         *string `json:"source"`
	Destination    *string `json:"destination"`
	OriginalTarget *string `json:"originalTarget"`
	RouteTarget    *string `json:"routeTarget"`
	InboundTag     *string `json:"inboundTag"`
	InboundName    *string `json:"inboundName"`
	InboundLocal   *string `json:"inboundLocal"`
	OutboundTag    *string `json:"outboundTag"`
	Timestamp      int64   `json:"ts"`
}

const (
	// webhookWorkers is how many requests one notifier sends at once.
	webhookWorkers = 4
	// webhookQueueSize is how many events one notifier holds before it drops new ones.
	webhookQueueSize = 256
	// webhookProcessBudget bounds the requests in flight across all notifiers,
	// however many rules have a webhook.
	webhookProcessBudget = 64
	// webhookDropLogInterval spaces out the warnings about dropped events.
	webhookDropLogInterval = 10 * time.Second
)

var webhookSlots = make(chan struct{}, webhookProcessBudget)

type WebhookNotifier struct {
	ctx           context.Context
	cancel        context.CancelFunc
	url           string
	headers       map[string]string
	deduplication uint32
	client        *http.Client
	seen          sync.Map
	lastSweep     atomic.Int64
	queue         chan *event
	done          chan struct{}
	dropped       atomic.Uint64
	lastDropLog   atomic.Int64

	// mu orders starting the workers against Close, so that no worker is
	// added to wg once Close waits on it.
	mu      sync.Mutex
	started bool
	closed  bool
	wg      sync.WaitGroup
}

func NewWebhookNotifier(ctx context.Context, cfg *WebhookConfig) (*WebhookNotifier, error) {
	if cfg == nil || cfg.Url == "" {
		return nil, nil
	}

	httpURL, socketPath := utils.SplitHTTPUnixURL(cfg.Url)
	wctx, cancel := context.WithCancel(ctx)
	h := &WebhookNotifier{
		ctx:           wctx,
		cancel:        cancel,
		url:           httpURL,
		deduplication: cfg.Deduplication,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		queue: make(chan *event, webhookQueueSize),
		done:  make(chan struct{}),
	}

	if socketPath != "" {
		dialAddr := utils.ResolveSocketPath(socketPath)
		h.client.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", dialAddr)
			},
		}
	}

	if len(cfg.Headers) > 0 {
		h.headers = make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			h.headers[k] = v
		}
	}

	return h, nil
}

func (h *WebhookNotifier) Fire(ctx routing.Context, outboundTag string) {
	ev := buildEvent(ctx, outboundTag)

	email := ""
	if ev.Email != nil {
		email = *ev.Email
	}
	if h.isDuplicate(email) {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if !h.started {
		h.started = true
		h.wg.Add(webhookWorkers)
		for range webhookWorkers {
			go h.work()
		}
	}
	select {
	case h.queue <- ev:
	default:
		h.drop()
	}
}

// Dropped reports how many events were dropped because the queue was full.
func (h *WebhookNotifier) Dropped() uint64 {
	return h.dropped.Load()
}

func (h *WebhookNotifier) drop() {
	total := h.dropped.Add(1)
	now := time.Now().UnixNano()
	last := h.lastDropLog.Load()
	if now-last >= int64(webhookDropLogInterval) && h.lastDropLog.CompareAndSwap(last, now) {
		errors.LogWarning(h.ctx, "webhook: queue full, ", total, " event(s) dropped so far for ", h.url)
	}
}

func (h *WebhookNotifier) work() {
	defer h.wg.Done()
	for {
		select {
		case <-h.done:
			return
		case ev := <-h.queue:
			select {
			case webhookSlots <- struct{}{}:
			case <-h.done:
				return
			}
			h.post(ev)
			<-webhookSlots
		}
	}
}

func buildEvent(ctx routing.Context, outboundTag string) *event {
	ev := &event{
		Timestamp:   time.Now().Unix(),
		OutboundTag: ptr(outboundTag),
		InboundTag:  ptr(ctx.GetInboundTag()),
		Protocol:    ptr(ctx.GetProtocol()),
		Network:     ptr(ctx.GetNetwork().SystemString()),
	}

	if user := ctx.GetUser(); user != "" {
		ev.Email = ptr(user)
	}

	if srcIPs := ctx.GetSourceIPs(); len(srcIPs) > 0 {
		srcPort := ctx.GetSourcePort()
		ev.Source = ptr(net.JoinHostPort(srcIPs[0].String(), srcPort.String()))
	}

	targetPort := ctx.GetTargetPort()
	if domain := ctx.GetTargetDomain(); domain != "" {
		ev.Destination = ptr(net.JoinHostPort(domain, targetPort.String()))
	} else if targetIPs := ctx.GetTargetIPs(); len(targetIPs) > 0 {
		ev.Destination = ptr(net.JoinHostPort(targetIPs[0].String(), targetPort.String()))
	}

	if localIPs := ctx.GetLocalIPs(); len(localIPs) > 0 {
		localPort := ctx.GetLocalPort()
		ev.InboundLocal = ptr(net.JoinHostPort(localIPs[0].String(), localPort.String()))
	}

	if sctx, ok := ctx.(*routing_session.Context); ok {
		enrichFromSession(ev, sctx)
	}

	return ev
}

func enrichFromSession(ev *event, sctx *routing_session.Context) {
	if sctx.Inbound != nil {
		ev.InboundName = ptr(sctx.Inbound.Name)
		if sctx.Inbound.User != nil {
			ev.Level = ptr(sctx.Inbound.User.Level)
		}
	}
	if sctx.Outbound != nil {
		if sctx.Outbound.OriginalTarget.Address != nil {
			ev.OriginalTarget = ptr(sctx.Outbound.OriginalTarget.String())
		}
		if sctx.Outbound.RouteTarget.Address != nil {
			ev.RouteTarget = ptr(sctx.Outbound.RouteTarget.String())
		}
	}
}

func (h *WebhookNotifier) post(ev *event) {
	body, err := json.Marshal(ev)
	if err != nil {
		errors.LogWarning(h.ctx, "webhook: marshal failed: ", err)
		return
	}

	req, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		errors.LogWarning(h.ctx, "webhook: request build failed: ", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	for k, v := range h.headers {
		req.Header.Set(k, v)
	}

	resp, err := h.client.Do(req)
	if err != nil {
		errors.LogInfo(h.ctx, "webhook: POST failed: ", err)
		return
	}
	defer func() {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
	if resp.StatusCode >= 400 {
		errors.LogWarning(context.Background(), "webhook: POST returned status ", resp.StatusCode)
	}
}

func (h *WebhookNotifier) isDuplicate(email string) bool {
	if h.deduplication == 0 || email == "" {
		return false
	}
	ttl := time.Duration(h.deduplication) * time.Second
	now := time.Now()
	h.maybeSweep(now, ttl)
	if v, loaded := h.seen.LoadOrStore(email, now); loaded {
		if now.Sub(v.(time.Time)) < ttl {
			return true
		}
		h.seen.Store(email, now)
	}
	return false
}

func (h *WebhookNotifier) maybeSweep(now time.Time, ttl time.Duration) {
	last := h.lastSweep.Load()
	if now.UnixNano()-last < int64(ttl) {
		return
	}
	if !h.lastSweep.CompareAndSwap(last, now.UnixNano()) {
		return // another goroutine did the sweep
	}
	h.seen.Range(func(key, value any) bool {
		if now.Sub(value.(time.Time)) >= ttl {
			h.seen.Delete(key)
		}
		return true
	})
}

// Close stops sending, drops the events still queued and returns once no
// request is in flight. It can be called more than once.
func (h *WebhookNotifier) Close() error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		h.cancel()
		close(h.done)
	}
	h.mu.Unlock()
	h.wg.Wait()
	h.client.CloseIdleConnections()
	return nil
}
