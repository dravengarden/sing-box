package dohfailover

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
)

type stubTransport struct {
	tag   string
	delay time.Duration
	err   error
	rcode int
	calls atomic.Int32
}

func (s *stubTransport) Type() string                                       { return "stub" }
func (s *stubTransport) Tag() string                                        { return s.tag }
func (s *stubTransport) Dependencies() []string                             { return nil }
func (s *stubTransport) Start(adapter.StartStage, *adapter.Scope) error     { return nil }
func (s *stubTransport) Reset()                                             {}
func (s *stubTransport) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	s.calls.Add(1)
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	resp := new(dns.Msg)
	resp.SetReply(m)
	resp.Rcode = s.rcode
	return resp, nil
}
func (s *stubTransport) ExchangeAsync(ctx context.Context, m *dns.Msg, cb func(*dns.Msg, error)) {
	go func() {
		r, err := s.Exchange(ctx, m)
		cb(r, err)
	}()
}

func TestStaggeredHedgeAndPenalty(t *testing.T) {
	slow := &stubTransport{tag: "slow", delay: 500 * time.Millisecond, rcode: dns.RcodeSuccess}
	fast := &stubTransport{tag: "fast", delay: 5 * time.Millisecond, rcode: dns.RcodeSuccess}
	tr := &Transport{
		tag:            "dns-public",
		trustClass:     "public",
		children:       []adapter.DNSTransport{slow, fast},
		penalizedUntil: make([]time.Time, 2),
		attemptCeiling: time.Second,
		hedgeStagger:   30 * time.Millisecond,
		penaltyWindow:  time.Minute,
	}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)

	start := time.Now()
	resp, err := tr.Exchange(context.Background(), req)
	if err != nil || resp == nil || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("first exchange failed: resp=%v err=%v", resp, err)
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Fatalf("expected hedge to beat slow primary, took %v", time.Since(start))
	}
	// Second query must prefer fast directly because slow was penalized.
	slowBefore := slow.calls.Load()
	resp2, err := tr.Exchange(context.Background(), req)
	if err != nil || resp2 == nil {
		t.Fatalf("second exchange failed: %v", err)
	}
	if slow.calls.Load() != slowBefore {
		t.Fatalf("expected slow endpoint to stay penalized, calls=%d->%d", slowBefore, slow.calls.Load())
	}
}

func TestAllFailClosesCleanly(t *testing.T) {
	a := &stubTransport{tag: "a", err: errors.New("boom")}
	b := &stubTransport{tag: "b", rcode: dns.RcodeServerFailure}
	tr := &Transport{
		tag:            "dns-private",
		trustClass:     "private",
		children:       []adapter.DNSTransport{a, b},
		penalizedUntil: make([]time.Time, 2),
		attemptCeiling: 200 * time.Millisecond,
		hedgeStagger:   20 * time.Millisecond,
		penaltyWindow:  time.Minute,
	}
	req := new(dns.Msg)
	req.SetQuestion("hawk.hs.stormbird.xyz.", dns.TypeA)
	if _, err := tr.Exchange(context.Background(), req); err == nil {
		t.Fatalf("expected error when all authorized resolvers in trust class fail")
	}
}
