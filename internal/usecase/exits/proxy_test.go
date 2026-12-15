package exits_test

import (
	"context"
	"testing"
	"time"

	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/usecase/exits"
)

// proxyRig is a rig whose policy holds a proxy exit alone.
func proxyRig() *rig {
	r := newRig()
	proxy := r.cfg.Exits[0]
	proxy.Name, proxy.Kind, proxy.Slot = "aiproxy", policy.ExitProxy, 1
	proxy.Iface, proxy.Conf, proxy.Endpoints, proxy.Renew = "", "", nil, nil
	proxy.Proxy = &policy.ProxyExit{Listen: 12080, UpstreamFile: "/etc/vnm/exits/aiproxy/url"}
	r.cfg.Exits = []policy.Exit{proxy}
	return r
}

// checkAt advances the clock by step and checks.
func (r *rig) checkAt(t *testing.T, step time.Duration) exits.Status {
	t.Helper()
	r.now = r.now.Add(step)
	st, err := r.sup.Check(context.Background(), r.cfg)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(st) != 1 {
		t.Fatalf("statuses = %+v, want one", st)
	}
	return st[0]
}

// A proxy exit has no interface: it is judged by its probe through the
// upstream alone, trusted at once by a starting agent, and its interface is
// never read, created or removed.
func TestProxyExitIsJudgedByItsProbeAlone(t *testing.T) {
	r := proxyRig()
	st := r.checkAt(t, 15*time.Second)
	if !st.Healthy || !st.Present || st.Slot != 1 {
		t.Fatalf("first check of a working upstream = %+v, want healthy and present at once", st)
	}
	if len(r.dev.calls) != 0 || len(r.dev.ensured) != 0 {
		t.Fatalf("device touched for a proxy exit: calls %v, ensured %v", r.dev.calls, r.dev.ensured)
	}
	// The exit leaves the policy: nothing to remove.
	r.cfg.Exits = nil
	if _, err := r.sup.Check(context.Background(), r.cfg); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(r.dev.calls) != 0 {
		t.Fatalf("removing a proxy exit touched the device: %v", r.dev.calls)
	}
}

// A live proxy exit is probed once a minute — its probe goes through a
// billed upstream; once a probe fails it is probed every check and declared
// dead after three failures, then needs four passes to come back.
func TestProxyExitProbeCadenceAndThresholds(t *testing.T) {
	r := proxyRig()
	counting := &countingProber{prober: r.proxy}
	r.sup = exits.NewSupervisor(r.dev, r.probe, counting, r.renew, func() time.Time { return r.now })

	r.checkAt(t, 15*time.Second)
	for range 3 {
		r.checkAt(t, 15*time.Second)
	}
	if counting.n != 1 {
		t.Fatalf("probes within a minute of a passed one = %d, want 1", counting.n)
	}
	r.checkAt(t, 15*time.Second) // a minute after the first probe
	if counting.n != 2 {
		t.Fatalf("probes after a minute = %d, want 2", counting.n)
	}

	r.proxy.ok = false
	r.now = r.now.Add(exits.ProxyProbeEvery)
	for i := range 3 {
		st := r.checkAt(t, 15*time.Second)
		if wantDead := i == 2; st.Healthy == wantDead {
			t.Fatalf("failed probe %d: healthy %v, want dead only after the third", i+1, st.Healthy)
		}
	}
	r.proxy.ok = true
	for i := range 4 {
		st := r.checkAt(t, 15*time.Second)
		if wantAlive := i == 3; st.Healthy != wantAlive {
			t.Fatalf("passed probe %d: healthy %v, want alive only after the fourth", i+1, st.Healthy)
		}
	}
}

// A probe that cannot be made at all says nothing: the verdict stands.
func TestProxyExitUnknownProbeKeepsVerdict(t *testing.T) {
	r := proxyRig()
	if st := r.checkAt(t, 15*time.Second); !st.Healthy {
		t.Fatalf("first check = %+v, want healthy", st)
	}
	r.proxy.ok, r.proxy.unknown = false, true
	r.now = r.now.Add(exits.ProxyProbeEvery)
	for range 5 {
		r.now = r.now.Add(15 * time.Second)
		st, _ := r.sup.Check(context.Background(), r.cfg)
		if !st[0].Healthy {
			t.Fatalf("unknown probes declared the proxy exit dead: %+v", st[0])
		}
	}
}

type countingProber struct {
	*prober
	n int
}

func (c *countingProber) Probe(ctx context.Context, e policy.Exit) error {
	c.n++
	return c.prober.Probe(ctx, e)
}

// A relay that stops is noticed on the next pass, whatever the cached probe
// through the upstream said: the exit dies in three checks, not a minute
// later.
func TestProxyExitStoppedRelayIsNotHiddenByTheCache(t *testing.T) {
	r := proxyRig()
	counting := &countingProber{prober: r.proxy}
	r.sup = exits.NewSupervisor(r.dev, r.probe, counting, r.renew, func() time.Time { return r.now })
	if st := r.checkAt(t, 15*time.Second); !st.Healthy {
		t.Fatalf("first check = %+v", st)
	}
	r.proxy.down = true
	for i := range 3 {
		st := r.checkAt(t, 15*time.Second)
		if wantDead := i == 2; st.Healthy == wantDead {
			t.Fatalf("check %d with the relay stopped: healthy %v, want dead after the third", i+1, st.Healthy)
		}
	}
	if counting.n != 1 {
		t.Fatalf("probes through the upstream = %d, want only the first: a stopped relay needs none", counting.n)
	}
}
