// Package routesnapshot owns compiled routing rules, never their shared services.
package routesnapshot

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

// RouteSnapshot is immutable after publication. The initial reference belongs
// to the router and transfers to the transaction while held for rollback.
type RouteSnapshot struct {
	Generation uint64
	Digest     [32]byte
	Rules      []adapter.Rule
	refs       atomic.Int64
}

func New(generation uint64, digest [32]byte, rules []adapter.Rule) *RouteSnapshot {
	s := &RouteSnapshot{Generation: generation, Digest: digest, Rules: rules}
	s.refs.Store(1)
	return s
}

// Acquire retries only if retirement won the race with pinning the table.
func Acquire(active *atomic.Pointer[RouteSnapshot]) *RouteSnapshot {
	for {
		s := active.Load()
		if s == nil {
			return nil
		}
		for n := s.refs.Load(); n > 0; n = s.refs.Load() {
			if s.refs.CompareAndSwap(n, n+1) {
				return s
			}
		}
	}
}

// Drop releases one reference. A slow match never delays publication.
func (s *RouteSnapshot) Drop() error {
	if s == nil || s.refs.Add(-1) != 0 {
		return nil
	}
	var result error
	for _, rule := range slices.Backward(s.Rules) {
		if err := rule.Close(); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

// Parse makes a private copy through the same decoder as startup. Compiled
// matchers may retain slices and pointers from the option value.
func Parse(ctx context.Context, in option.Rule) (option.Rule, error) {
	if in.Type == "" {
		in.Type = C.RuleTypeDefault
	}
	action := &in.DefaultOptions.RuleAction
	if in.Type == C.RuleTypeLogical {
		action = &in.LogicalOptions.RuleAction
	}
	if action.Action == "" {
		action.Action = C.RuleActionTypeRoute
	}
	data, err := json.Marshal(in)
	if err != nil {
		return option.Rule{}, err
	}
	var out option.Rule
	err = json.UnmarshalContext(ctx, data, &out)
	return out, err
}
