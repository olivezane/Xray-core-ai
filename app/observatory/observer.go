package observatory

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet/tagged"
	"google.golang.org/protobuf/proto"
)

// maxConcurrentProbes bounds the probes one round runs at once when
// concurrency is enabled.
const maxConcurrentProbes = 32

type Observer struct {
	config *Config
	ctx    context.Context
	cancel context.CancelFunc
	// background is closed when the probing loop has returned, nil if it never ran.
	background chan struct{}

	statusLock sync.Mutex
	status     []*OutboundStatus

	ohm        outbound.Manager
	dispatcher routing.Dispatcher
}

// GetObservation returns a snapshot of the probe results. The caller owns it:
// later probes do not change it, and changing it does not affect the observer.
func (o *Observer) GetObservation(ctx context.Context) (proto.Message, error) {
	o.statusLock.Lock()
	defer o.statusLock.Unlock()
	// One allocation for the copies: balancers read this for every connection.
	copies := make([]OutboundStatus, len(o.status))
	status := make([]*OutboundStatus, len(o.status))
	for i, s := range o.status {
		// Every field this observer sets; it never sets HealthPing.
		c := &copies[i]
		c.Alive = s.Alive
		c.Delay = s.Delay
		c.LastErrorReason = s.LastErrorReason
		c.OutboundTag = s.OutboundTag
		c.LastSeenTime = s.LastSeenTime
		c.LastTryTime = s.LastTryTime
		status[i] = c
	}
	return &ObservationResult{Status: status}, nil
}

func (o *Observer) Start() error {
	if o.config != nil && len(o.config.SubjectSelector) != 0 && o.background == nil {
		o.background = make(chan struct{})
		go func() {
			defer close(o.background)
			o.probeLoop()
		}()
	}
	return nil
}

// Close stops probing and returns once every probe has finished.
func (o *Observer) Close() error {
	o.cancel()
	if o.background != nil {
		<-o.background
	}
	return nil
}

func (o *Observer) sleep(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-o.ctx.Done():
		return false
	}
}

func (o *Observer) probeLoop() {
	for o.ctx.Err() == nil {
		outbounds := o.ohm.Select(o.config.SubjectSelector)

		o.clearRemovedOutbounds(outbounds)

		sleepTime := time.Second * 10
		if o.config.ProbeInterval != 0 {
			sleepTime = time.Duration(o.config.ProbeInterval)
		}

		if len(outbounds) == 0 {
			errors.LogWarning(o.ctx, "no outbound matches subjectSelector ", o.config.SubjectSelector)
			if !o.sleep(sleepTime) {
				return
			}
			continue
		}

		if !o.config.EnableConcurrency {
			sort.Strings(outbounds)
			for _, v := range outbounds {
				result := o.probe(v)
				o.updateStatusForResult(v, &result)
				if !o.sleep(sleepTime) {
					return
				}
			}
			continue
		}

		o.probeConcurrently(outbounds)
		if !o.sleep(sleepTime) {
			return
		}
	}
}

// probeConcurrently probes the outbounds, at most maxConcurrentProbes at a
// time, and returns when all of them are done or the observer is closed.
func (o *Observer) probeConcurrently(outbounds []string) {
	slots := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, v := range outbounds {
		select {
		case slots <- struct{}{}:
		case <-o.ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			result := o.probe(v)
			o.updateStatusForResult(v, &result)
		}()
	}
}

func (o *Observer) clearRemovedOutbounds(outbounds []string) {
	o.statusLock.Lock()
	defer o.statusLock.Unlock()
	if len(o.status) == 0 {
		return
	}
	var pruned []*OutboundStatus
	for _, status := range o.status {
		if slices.Contains(outbounds, status.OutboundTag) {
			pruned = append(pruned, status)
		}
	}
	o.status = pruned
}

func (o *Observer) probe(outbound string) ProbeResult {
	errorCollectorForRequest := newErrorCollector()
	probeCtx, cancel := context.WithTimeout(o.ctx, time.Second*5)
	defer cancel()

	httpTransport := http.Transport{
		DisableKeepAlives: true,
		Proxy: func(*http.Request) (*url.URL, error) {
			return nil, nil
		},
		DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
			dest, err := v2net.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, errors.New("cannot understand address").Base(err)
			}
			conn, err := tagged.Dialer(ctx, o.dispatcher, dest, outbound)
			if err != nil {
				return nil, errors.New("cannot dial remote address ", dest).Base(err)
			}
			return conn, nil
		},
		TLSHandshakeTimeout: time.Second * 5,
	}
	httpClient := &http.Client{
		Transport: &httpTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Jar:     nil,
		Timeout: time.Second * 5,
	}
	probeURL := "https://www.google.com/generate_204"
	if o.config.ProbeUrl != "" {
		probeURL = o.config.ProbeUrl
	}
	trackedCtx := session.TrackedConnectionError(probeCtx, errorCollectorForRequest)
	startTime := time.Now()
	req, err := http.NewRequestWithContext(trackedCtx, http.MethodGet, probeURL, nil)
	if err == nil {
		utils.TryDefaultHeadersWith(req.Header, "nav")
		var response *http.Response
		response, err = httpClient.Do(req)
		if err != nil {
			err = errors.New("outbound failed to relay connection").Base(err)
		} else if response.Body != nil {
			response.Body.Close()
		}
	}
	GETTime := time.Since(startTime)
	if err != nil {
		errorMessage := "the outbound " + outbound + " is dead: GET request failed:" + err.Error() + "with outbound handler report underlying connection failed"
		errors.LogInfoInner(o.ctx, errorCollectorForRequest.UnderlyingError(), errorMessage)
		return ProbeResult{Alive: false, LastErrorReason: errorMessage}
	}
	errors.LogInfo(o.ctx, "the outbound ", outbound, " is alive:", GETTime.Seconds())
	return ProbeResult{Alive: true, Delay: GETTime.Milliseconds()}
}

func (o *Observer) updateStatusForResult(outbound string, result *ProbeResult) {
	o.statusLock.Lock()
	defer o.statusLock.Unlock()
	var status *OutboundStatus
	if location := o.findStatusLocationLockHolderOnly(outbound); location != -1 {
		status = o.status[location]
	} else {
		status = &OutboundStatus{}
		o.status = append(o.status, status)
	}

	status.LastTryTime = time.Now().Unix()
	status.OutboundTag = outbound
	status.Alive = result.Alive
	if result.Alive {
		status.Delay = result.Delay
		status.LastSeenTime = status.LastTryTime
		status.LastErrorReason = ""
	} else {
		status.LastErrorReason = result.LastErrorReason
		status.Delay = 99999999
	}
}

func (o *Observer) findStatusLocationLockHolderOnly(outbound string) int {
	for i, v := range o.status {
		if v.OutboundTag == outbound {
			return i
		}
	}
	return -1
}

func New(ctx context.Context, config *Config, outboundManager outbound.Manager, dispatcher routing.Dispatcher) *Observer {
	ctx, cancel := context.WithCancel(ctx)
	return &Observer{
		config:     config,
		ctx:        ctx,
		cancel:     cancel,
		ohm:        outboundManager,
		dispatcher: dispatcher,
	}
}
