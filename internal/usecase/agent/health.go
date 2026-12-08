package agent

import (
	"context"
	"errors"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/usecase/apply"
	"github.com/lib4u/vnm/internal/usecase/exits"
	"github.com/lib4u/vnm/internal/usecase/planner"
)

// syncHealth brings the kernel's health for the applied state up to the
// exits' checks and the resolver — also when the policy cannot be planned.
func (a *Agent) syncHealth(ctx context.Context, statuses []exits.Status) error {
	if a.applied == nil {
		return nil
	}
	a.checkHealth(ctx)
	healthy := make(map[int]bool, len(statuses))
	for _, st := range statuses {
		healthy[st.Slot] = st.Healthy
	}
	h := netstate.Health{
		DeadSlots:  planner.DeadSlots(a.applied.Classify.Exits, healthy),
		ResolverUp: a.applied.DNS.Enabled() && a.d.Resolver.Up(ctx, a.applied.DNS.Port),
	}
	if a.healthSynced && h.Equal(a.applied.Health) {
		return nil
	}
	return a.setHealth(ctx, h)
}

// checkHealth makes the next health sync rewrite the health sets when the
// kernel no longer holds the health applied last. Nothing but the agent writes
// them, yet a dead exit left behind would refuse its traffic for good: the
// agent rewrites health only when it changes, and Verify looks at the rules,
// the routes and the table, not at the sets' elements. Sets that cannot be
// read are rewritten as well: rewriting is idempotent.
func (a *Agent) checkHealth(ctx context.Context) {
	if !a.healthSynced {
		return
	}
	err := a.d.Kernel.VerifyHealth(ctx, a.applied.Health)
	if err == nil {
		return
	}
	a.healthSynced = false
	if errors.Is(err, apply.ErrDiverged) {
		a.drift++
		a.d.Log.Warn("the kernel does not hold the applied health, rewriting it", "error", err)
		return
	}
	a.d.Log.Warn("health not verified, rewriting it", "error", err)
}

func (a *Agent) setHealth(ctx context.Context, h netstate.Health) error {
	if err := a.d.Kernel.SetHealth(ctx, h); err != nil {
		a.applyErrors++
		a.healthSynced = false
		return err
	}
	a.applied.Health, a.healthSynced = h, true
	a.d.Log.Info("health applied", "dead_exits", h.DeadSlots, "resolver_up", h.ResolverUp)
	return nil
}
