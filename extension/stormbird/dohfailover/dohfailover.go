package dohfailover

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	singdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	TypeHTTPSFailover = "https_failover"
	AliasStormbirdDoH = "stormbird-doh"

	defaultAttemptCeiling = 2 * time.Second
	defaultHedgeStagger   = 400 * time.Millisecond
	defaultPenaltyWindow  = 30 * time.Second
)

// Options configures a trust-class-scoped hedged DoH transport. Endpoints MUST
// belong to the same trust class (e.g. "public", "private", or "overlay");
// queries never hedge across trust classes.
type Options struct {
	TrustClass     string                                `json:"trust_class,omitempty"`
	Endpoints      []option.RemoteHTTPSDNSServerOptions  `json:"endpoints"`
	AttemptTimeout badoption.Duration                    `json:"attempt_timeout,omitempty"`
	HedgeStagger   badoption.Duration                    `json:"hedge_stagger,omitempty"`
	PenaltyWindow  badoption.Duration                    `json:"penalty_window,omitempty"`
}

func Register(registry *singdns.TransportRegistry) {
	if registry == nil {
		return
	}
	singdns.RegisterTransport[Options](registry, TypeHTTPSFailover, New)
	singdns.RegisterTransport[Options](registry, AliasStormbirdDoH, New)
}

func New(ctx context.Context, logger log.ContextLogger, tag string, options Options) (adapter.DNSTransport, error) {
	if len(options.Endpoints) == 0 {
		return nil, errors.New("https_failover requires at least one endpoint")
	}
	children := make([]adapter.DNSTransport, 0, len(options.Endpoints))
	for index, endpoint := range options.Endpoints {
		child, err := transport.NewHTTPS(ctx, logger, fmt.Sprintf("%s-%d", tag, index), endpoint)
		if err != nil {
			return nil, err
		}
		children = append(children, child)
	}
	t := &Transport{
		tag:            tag,
		trustClass:     options.TrustClass,
		children:       children,
		penalizedUntil: make([]time.Time, len(children)),
		attemptCeiling: time.Duration(options.AttemptTimeout),
		hedgeStagger:   time.Duration(options.HedgeStagger),
		penaltyWindow:  time.Duration(options.PenaltyWindow),
	}
	return t, nil
}

type Transport struct {
	tag        string
	trustClass string
	children   []adapter.DNSTransport

	mu             sync.Mutex
	penalizedUntil []time.Time

	now            func() time.Time
	attemptCeiling time.Duration
	hedgeStagger   time.Duration
	penaltyWindow  time.Duration
}

type attemptResult struct {
	orderPos int
	childIdx int
	response *dns.Msg
	err      error
}

func (t *Transport) Type() string           { return TypeHTTPSFailover }
func (t *Transport) Tag() string            { return t.tag }
func (t *Transport) TrustClass() string     { return t.trustClass }
func (t *Transport) Dependencies() []string { return nil }

func (t *Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	for _, child := range t.children {
		if err := scope.Start("dns/"+child.Type()+"["+child.Tag()+"]", child, stage); err != nil {
			return err
		}
	}
	return nil
}

func (t *Transport) Reset() {
	t.mu.Lock()
	for i := range t.penalizedUntil {
		t.penalizedUntil[i] = time.Time{}
	}
	t.mu.Unlock()
	for _, child := range t.children {
		child.Reset()
	}
}

func (t *Transport) currentTime() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *Transport) attemptDuration() time.Duration {
	if t.attemptCeiling > 0 {
		return t.attemptCeiling
	}
	return defaultAttemptCeiling
}

func (t *Transport) hedgeDuration() time.Duration {
	if t.hedgeStagger > 0 {
		return t.hedgeStagger
	}
	return defaultHedgeStagger
}

func (t *Transport) penaltyDuration() time.Duration {
	if t.penaltyWindow > 0 {
		return t.penaltyWindow
	}
	return defaultPenaltyWindow
}

func (t *Transport) orderedChildren(now time.Time) []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	healthy := make([]int, 0, len(t.children))
	penalized := make([]int, 0, len(t.children))
	for i := range t.children {
		if now.Before(t.penalizedUntil[i]) {
			penalized = append(penalized, i)
		} else {
			healthy = append(healthy, i)
		}
	}
	return append(healthy, penalized...)
}

func (t *Transport) penalize(index int, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if index >= 0 && index < len(t.penalizedUntil) {
		t.penalizedUntil[index] = now.Add(t.penaltyDuration())
	}
}

func (t *Transport) clearPenalty(index int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if index >= 0 && index < len(t.penalizedUntil) {
		t.penalizedUntil[index] = time.Time{}
	}
}

func (t *Transport) attemptBudgets(ctx context.Context, count int) (attemptLimit, hedgeDelay time.Duration) {
	attemptLimit = t.attemptDuration()
	hedgeDelay = t.hedgeDuration()
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return time.Nanosecond, time.Nanosecond
		}
		if remaining < attemptLimit {
			attemptLimit = remaining
		}
		if count > 1 {
			fairStagger := remaining / time.Duration(count)
			if fairStagger < hedgeDelay {
				hedgeDelay = max(fairStagger, time.Millisecond)
			}
		}
	}
	if hedgeDelay > attemptLimit {
		hedgeDelay = attemptLimit
	}
	return attemptLimit, hedgeDelay
}

func isUsableResponse(res attemptResult) bool {
	return res.err == nil && res.response != nil && res.response.Rcode != dns.RcodeServerFailure
}

func stopTimer(timer **time.Timer) {
	if *timer == nil {
		return
	}
	if !(*timer).Stop() {
		select {
		case <-(*timer).C:
		default:
		}
	}
	*timer = nil
}

func resetTimer(timer **time.Timer, delay time.Duration, hasMore bool) <-chan time.Time {
	stopTimer(timer)
	if !hasMore {
		return nil
	}
	*timer = time.NewTimer(delay)
	return (*timer).C
}

func (t *Transport) Exchange(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
	if len(t.children) == 0 {
		return nil, errors.New("no https_failover endpoints")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	order := t.orderedChildren(t.currentTime())
	attemptLimit, hedgeDelay := t.attemptBudgets(ctx, len(order))

	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	results := make(chan attemptResult, len(order))
	finished := make([]bool, len(order))
	launched := 0
	launchNext := func() {
		pos := launched
		launched++
		childIdx := order[pos]
		child := t.children[childIdx]
		var req *dns.Msg
		if message != nil {
			req = message.Copy()
		}
		go func() {
			attemptCtx, cancel := context.WithTimeout(raceCtx, attemptLimit)
			defer cancel()
			resp, err := child.Exchange(attemptCtx, req)
			results <- attemptResult{orderPos: pos, childIdx: childIdx, response: resp, err: err}
		}()
	}

	var hedgeTimer *time.Timer
	defer stopTimer(&hedgeTimer)

	launchNext()
	hedgeCh := resetTimer(&hedgeTimer, hedgeDelay, launched < len(order))

	completed := 0
	var last error
	for completed < len(order) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-hedgeCh:
			launchNext()
			hedgeCh = resetTimer(&hedgeTimer, hedgeDelay, launched < len(order))
		case res := <-results:
			completed++
			finished[res.orderPos] = true
			if isUsableResponse(res) {
				now := t.currentTime()
				t.clearPenalty(res.childIdx)
				for pos := 0; pos < res.orderPos && pos < launched; pos++ {
					if !finished[pos] {
						t.penalize(order[pos], now)
					}
				}
				return res.response, nil
			}
			if res.err == nil {
				last = errors.New("https_failover server failure")
			} else if ctx.Err() != nil || errors.Is(res.err, context.Canceled) {
				last = res.err
			} else {
				t.children[res.childIdx].Reset()
				t.penalize(res.childIdx, t.currentTime())
				last = res.err
			}
			if launched < len(order) {
				launchNext()
				hedgeCh = resetTimer(&hedgeTimer, hedgeDelay, launched < len(order))
			}
		}
	}
	if last == nil {
		last = errors.New("https_failover exhausted")
	}
	return nil, last
}

func (t *Transport) ExchangeAsync(ctx context.Context, message *dns.Msg, callback func(*dns.Msg, error)) {
	go func() {
		resp, err := t.Exchange(ctx, message)
		callback(resp, err)
	}()
}
