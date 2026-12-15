package agent_test

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/testsupport"
	"github.com/lib4u/vnm/internal/usecase/agent"
)

// proxies records what the relays were asked to serve.
type proxies struct {
	mu      sync.Mutex
	updates [][]agent.ProxyRoute
	err     error
}

func (p *proxies) Update(routes []agent.ProxyRoute) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.updates = append(p.updates, routes)
	return p.err
}

func (p *proxies) Stats() map[string]agent.ProxyStats {
	return map[string]agent.ProxyStats{"aiproxy": {Connections: 3, BytesDown: 42}}
}

func (p *proxies) last() []agent.ProxyRoute {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.updates[len(p.updates)-1]
}

// The relays serve the policy's proxy exits on every pass while the egress is
// on, none while it is off: each with the resolved domains of its lists and
// its fallback exit's mark; what they relayed reaches the snapshot.
func TestAgentRunsProxyRelays(t *testing.T) {
	r := newRig()
	testsupport.WithProxyExit(&r.cfg.cfg)
	r.cfg.version = "v2"
	relays := &proxies{}
	r.buildWith(func(d *agent.Deps) { d.Proxies = relays })

	r.pass()
	got := relays.last()
	if len(got) != 1 || got[0].Exit.Name != "aiproxy" {
		t.Fatalf("relays serve %+v, want the proxy exit alone (no tunnel exit)", got)
	}
	if !slices.Equal(got[0].Domains, testsupport.AIDomains) {
		t.Fatalf("domains = %v, want the ai list's %v", got[0].Domains, testsupport.AIDomains)
	}
	if want := netstate.BypassToExit(0); got[0].Fallback != want {
		t.Fatalf("fallback mark = %#x, want warp's with the bypass bit %#x", got[0].Fallback, want)
	}
	if st := r.metrics.last.Proxies["aiproxy"]; st.Connections != 3 || st.BytesDown != 42 {
		t.Fatalf("snapshot proxies = %+v", r.metrics.last.Proxies)
	}

	// A relay that cannot read its upstream is reported, and the pass goes on.
	relays.err = errors.New("upstream file missing")
	before := r.metrics.passes
	r.pass()
	if r.metrics.passes != before+1 || !r.metrics.last.PolicyApplied {
		t.Fatalf("a relay error stopped the pass: passes %d→%d, applied %v", before, r.metrics.passes, r.metrics.last.PolicyApplied)
	}

	// Falling back to block: what names no listed domain is refused.
	r.cfg.cfg.Rules[1].Fallback, r.cfg.cfg.Rules[1].FallbackExit = policy.ActionBlock, ""
	r.cfg.version = "v3"
	r.pass()
	if got := relays.last(); got[0].Fallback != 0 {
		t.Fatalf("fallback mark with block = %#x, want none", got[0].Fallback)
	}

	r.cfg.cfg.Mode = policy.ModeOff
	r.cfg.version = "v4"
	r.pass()
	if got := relays.last(); len(got) != 0 {
		t.Fatalf("relays serve %+v with the egress off, want none", got)
	}
}

// A relay listens only while the applied state redirects to its port — and so
// shuts the port to everything else: a policy that cannot be applied yet
// starts no relay.
func TestAgentStartsNoRelayWithoutItsRules(t *testing.T) {
	r := newRig()
	testsupport.WithProxyExit(&r.cfg.cfg)
	r.cfg.version = "v2"
	relays := &proxies{}
	r.buildWith(func(d *agent.Deps) { d.Proxies = relays })
	r.kernel.applyErr = errors.New("nft: busy")

	r.pass()
	for _, update := range relays.updates {
		if len(update) != 0 {
			t.Fatalf("relays serve %+v before their rules are in the kernel", update)
		}
	}
	r.kernel.applyErr = nil
	r.pass()
	if got := relays.last(); len(got) != 1 || got[0].Exit.Name != "aiproxy" {
		t.Fatalf("relays serve %+v once applied, want the proxy exit", got)
	}
}
