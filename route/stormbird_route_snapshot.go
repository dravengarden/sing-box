package route

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/extension/stormbird/routesnapshot"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
)

type RouteSnapshot = routesnapshot.RouteSnapshot

var (
	ErrRouteSnapshotBusy   = errors.New("route snapshot transaction already active")
	ErrRouteSnapshotClosed = errors.New("route snapshot transaction finished")
)

type routeSnapshotUpdates struct {
	sync.Mutex
	started    atomic.Bool
	generation uint64
	pending    *PreparedRouteSnapshot
}

// RouteSnapshotStatus identifies the active table. Startup uses generation
// zero and an unset digest. Revert restores both fields without reusing IDs.
type RouteSnapshotStatus struct {
	Generation uint64
	Digest     [32]byte
	RuleCount  int
}

func (r *Router) RouteSnapshotStatus() RouteSnapshotStatus {
	s := r.activeRoutes.Load()
	if s == nil {
		return RouteSnapshotStatus{}
	}
	return RouteSnapshotStatus{Generation: s.Generation, Digest: s.Digest, RuleCount: len(s.Rules)}
}

func (r *Router) snapshotNeedsProcess(rule option.DefaultRule) bool {
	if isProcessRule(rule) {
		return true
	}
	for _, tag := range rule.RuleSet {
		if set, ok := r.RuleSet(tag); ok && set.Metadata().ContainsProcessRule {
			return true
		}
	}
	return false
}

func (r *Router) initializeRouteSnapshot() {
	r.activeRoutes.Store(routesnapshot.New(0, [32]byte{}, r.rules))
	r.rules = nil
}

func (r *Router) acquireRouteSnapshot() *RouteSnapshot {
	if s := routesnapshot.Acquire(&r.activeRoutes); s != nil {
		return s
	}
	return routesnapshot.New(0, [32]byte{}, nil)
}

// PreparedRouteSnapshot owns the inactive table, initially the candidate,
// then the predecessor. All transitions are serialized with router shutdown.
type PreparedRouteSnapshot struct {
	router    *Router
	inactive  *RouteSnapshot
	committed bool
}

// PrepareRouteSnapshot accepts the full rule table after Stormbird's caller
// has verified a strict user-domain-only diff against the running config.
// The digest identifies that config. Finish with Release or Revert.
func (r *Router) PrepareRouteSnapshot(ctx context.Context, options []option.Rule, digest [32]byte) (*PreparedRouteSnapshot, error) {
	u := &r.routeUpdates
	if !u.TryLock() {
		return nil, ErrRouteSnapshotBusy
	}
	defer u.Unlock()
	if u.pending != nil {
		return nil, ErrRouteSnapshotBusy
	}
	if !u.started.Load() {
		return nil, errors.New("route snapshot requires a running router")
	}
	candidate := routesnapshot.New(u.generation+1, digest, make([]adapter.Rule, 0, len(options)))
	defer func() {
		if u.pending == nil {
			candidate.Drop()
		}
	}()
	for i, raw := range options {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := R.ValidateNoNestedRuleActions(raw); err != nil {
			return nil, E.Cause(err, "parse rule[", i, "]")
		}
		parsed, err := routesnapshot.Parse(r.ctx, raw)
		if err != nil {
			return nil, E.Cause(err, "parse rule[", i, "]")
		}
		if (!r.NeedFindProcess() || r.processSearcher == nil) && hasRule([]option.Rule{parsed}, r.snapshotNeedsProcess) {
			return nil, E.New("rule[", i, "]: process searcher unavailable")
		}
		if r.neighborResolver == nil && hasRule([]option.Rule{parsed}, isNeighborRule) {
			return nil, E.New("rule[", i, "]: neighbor resolver unavailable")
		}
		rule, err := R.NewRule(r.ctx, r.logger, parsed, true)
		if err != nil {
			return nil, E.Cause(err, "compile rule[", i, "]")
		}
		candidate.Rules = append(candidate.Rules, rule)
	}
	if err := r.validateRuleActions(candidate.Rules); err != nil {
		return nil, err
	}
	for i, rule := range candidate.Rules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := rule.Start(); err != nil {
			return nil, E.Cause(err, "initialize rule[", i, "]")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	u.pending = &PreparedRouteSnapshot{router: r, inactive: candidate}
	return u.pending, nil
}

func (p *PreparedRouteSnapshot) Commit() error {
	r := p.router
	u := &r.routeUpdates
	u.Lock()
	defer u.Unlock()
	if u.pending != p {
		return ErrRouteSnapshotClosed
	}
	if !p.committed {
		u.generation = p.inactive.Generation
		p.inactive = r.activeRoutes.Swap(p.inactive)
		p.committed = true
	}
	return nil
}

// Revert restores the exact predecessor or discards an unpublished candidate.
func (p *PreparedRouteSnapshot) Revert() error { return p.finish(true) }

// Release confirms a commit or discards an unpublished candidate.
func (p *PreparedRouteSnapshot) Release() error { return p.finish(false) }

func (p *PreparedRouteSnapshot) finish(revert bool) error {
	r := p.router
	u := &r.routeUpdates
	u.Lock()
	defer u.Unlock()
	if u.pending != p {
		return ErrRouteSnapshotClosed
	}
	if revert && p.committed {
		p.inactive = r.activeRoutes.Swap(p.inactive)
	}
	return u.discard()
}

func (u *routeSnapshotUpdates) discard() error {
	p := u.pending
	if p == nil {
		return nil
	}
	retired := p.inactive
	p.inactive = nil
	u.pending = nil
	return retired.Drop()
}

func (r *Router) closeRouteSnapshots() error {
	u := &r.routeUpdates
	u.Lock()
	defer u.Unlock()
	u.started.Store(false)
	return errors.Join(u.discard(), r.activeRoutes.Swap(nil).Drop())
}
