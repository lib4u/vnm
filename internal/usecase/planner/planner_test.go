package planner_test

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/testsupport"
	"github.com/lib4u/vnm/internal/usecase/planner"
)

func input() planner.Input {
	in := testsupport.PlanInput()
	in.Listen = netstate.Ports{TCP: []uint16{443, 22, 443}, UDP: []uint16{8851}}
	return in
}

func plan(t *testing.T, in planner.Input) netstate.State {
	t.Helper()
	state, err := planner.Plan(in)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	return state
}

func decisionFor(t *testing.T, s netstate.State, set string) netstate.Decision {
	t.Helper()
	for _, d := range s.Classify.Decisions {
		if d.Set == set {
			return d
		}
	}
	t.Fatalf("no decision for set %q in %+v", set, s.Classify.Decisions)
	return netstate.Decision{}
}

func TestPlanRoutesListThroughExit(t *testing.T) {
	s := plan(t, input())

	if got := decisionFor(t, s, "ru_ip_4").Verdict; got != netstate.VerdictExit(0) {
		t.Fatalf("ru_ip_4 verdict = %+v, want exit 0", got)
	}
	if got := decisionFor(t, s, "ru_suffix_d4").Verdict; got != netstate.VerdictExit(0) {
		t.Fatalf("ru_suffix_d4 verdict = %+v, want exit 0", got)
	}
	want := netstate.ExitRules(0)
	if !reflect.DeepEqual(s.Rules, want[:]) {
		t.Fatalf("rules = %+v, want %+v", s.Rules, want)
	}
	if len(s.Routes) != 1 || s.Routes[0] != (netstate.Route{Table: 51820, Dev: "warp"}) {
		t.Fatalf("routes = %+v", s.Routes)
	}
}

// Health must never change the classification or the rules — otherwise every
// health flap would rewrite the ruleset. A dead exit is only listed as dead;
// an exit without an interface also loses its route, so its unreachable rule
// fails the traffic with no agent involved (I-2).
func TestPlanExitHealth(t *testing.T) {
	healthy := plan(t, input())
	if len(healthy.Health.DeadSlots) != 0 || len(healthy.Routes) != 1 {
		t.Fatalf("healthy: dead %v routes %+v", healthy.Health.DeadSlots, healthy.Routes)
	}

	tests := []struct {
		name       string
		status     planner.ExitStatus
		wantRoutes int
	}{
		{"dead but present", planner.ExitStatus{Present: true}, 1},
		{"interface gone", planner.ExitStatus{}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := input()
			in.Exits = map[string]planner.ExitStatus{"warp": tt.status}
			got := plan(t, in)

			if !reflect.DeepEqual(got.Health.DeadSlots, []int{0}) {
				t.Errorf("dead slots = %v, want [0]", got.Health.DeadSlots)
			}
			if len(got.Routes) != tt.wantRoutes {
				t.Errorf("routes = %+v, want %d", got.Routes, tt.wantRoutes)
			}
			if !reflect.DeepEqual(got.Rules, healthy.Rules) || !reflect.DeepEqual(got.Classify, healthy.Classify) {
				t.Error("rules or classification changed with health")
			}
		})
	}
}

// IPv6 does not go through exits yet, and the node's native IPv6 is as public
// as its IPv4, so an IPv6 destination bound for an exit is blocked (ТЗ §3.5).
func TestPlanBlocksIPv6BoundForExit(t *testing.T) {
	s := plan(t, input())
	for _, set := range []string{"ru_ip_6", "ru_suffix_d6"} {
		if got := decisionFor(t, s, set).Verdict; got != netstate.VerdictBlock {
			t.Fatalf("%s verdict = %+v, want block", set, got)
		}
	}
}

// An empty set for a list with address sources would let its destinations out
// directly. The plan must fail instead of leaking.
func TestPlanRefusesUnresolvedList(t *testing.T) {
	in := input()
	in.Ranges = map[string][]netip.Prefix{}
	if _, err := planner.Plan(in); !errors.Is(err, planner.ErrUnresolvedList) {
		t.Fatalf("want ErrUnresolvedList, got %v", err)
	}
}

func TestPlanExemptsEndpointsAndLocalRanges(t *testing.T) {
	s := plan(t, input())
	exempt := func(addr netip.Addr) bool {
		for _, p := range s.Classify.Exempt {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, addr := range []netip.Addr{
		testsupport.WarpEndpoint.Addr(),        // or the exit tunnel would route into itself
		testsupport.Management.Addr(),          // configured
		netip.MustParseAddr("10.77.1.2"),       // private
		netip.MustParseAddr("127.0.0.1"),       // loopback
		netip.MustParseAddr("fe80::1"),         // link-local
		netip.MustParseAddr("100.64.0.1"),      // CGNAT
		netip.MustParseAddr("239.255.255.250"), // multicast
	} {
		if !exempt(addr) {
			t.Errorf("%v is not exempt", addr)
		}
	}
	if exempt(testsupport.RUSite) || exempt(testsupport.ForeignSite) {
		t.Error("an internet destination is exempt")
	}
}

func TestPlanObserveKeepsDecisions(t *testing.T) {
	in := input()
	in.Policy.Mode = policy.ModeObserve
	s := plan(t, in)
	if !s.Classify.Observe {
		t.Fatal("observe flag not set")
	}
	// Observe counts what enforce would do, so the decisions are the same.
	if !reflect.DeepEqual(s.Classify.Decisions, plan(t, input()).Classify.Decisions) {
		t.Fatal("observe decisions differ from enforce")
	}
}

func TestPlanOffOwnsNothing(t *testing.T) {
	in := input()
	in.Policy.Mode = policy.ModeOff
	in.Policy.Guard.Mode = policy.ModeOff
	if s := plan(t, in); !reflect.DeepEqual(s, netstate.State{}) {
		t.Fatalf("off state = %+v", s)
	}
}

// The guard is planned as it asks, and the egress likewise: `mode: off`
// lifts the destination policy, never the guard (G-4, G-7).
func TestPlanGuard(t *testing.T) {
	s := plan(t, input())
	want := netstate.Guard{Rules: []netstate.GuardRule{
		{List: "scanners", Set: "scanners_4", Family: netstate.IPv4, Log: true, Counter: "g_scanners_4"},
		{List: "scanners", Set: "scanners_6", Family: netstate.IPv6, Log: true, Counter: "g_scanners_6"},
	}}
	if !reflect.DeepEqual(s.Guard, want) {
		t.Fatalf("guard = %+v", s.Guard)
	}

	in := input()
	in.Policy.Mode = policy.ModeOff
	s = plan(t, in)
	switch {
	case s.Empty():
		t.Fatal("egress off removed the guard")
	case s.Classify.Classifies() || len(s.Classify.Exits) > 0 || len(s.Rules) > 0 || s.DNS.Enabled():
		t.Fatalf("egress off still classifies: %+v", s)
	case !reflect.DeepEqual(s.Guard, want):
		t.Fatalf("guard = %+v", s.Guard)
	}

	in = input()
	in.Policy.Guard.Mode = policy.ModeObserve
	if s := plan(t, in); !s.Guard.Observe {
		t.Fatal("observe flag not set")
	}
	in.Policy.Guard.Mode = policy.ModeOff
	if s := plan(t, in); s.Guard.Active() {
		t.Fatalf("guard off still planned: %+v", s.Guard)
	}
}

// The p2p part is planned on its own: with the egress and the guard off it
// still owns the table, and it classifies nothing (P-6).
func TestPlanP2P(t *testing.T) {
	in := input()
	in.Policy.Mode = policy.ModeOff
	in.Policy.Guard.Mode = policy.ModeOff
	in.Policy.P2P = policy.P2P{Mode: policy.ModeEnforce, Signatures: []policy.Signature{policy.SignatureUTPSyn, policy.SignatureDHT},
		Exempt: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("203.0.113.128/25"), netip.MustParsePrefix("198.51.100.0/24")}}
	s := plan(t, in)
	want := netstate.P2P{Signatures: []netstate.P2PSignature{
		{Name: "utp_syn", Counter: "p_utp_syn"},
		{Name: "dht", Counter: "p_dht"},
	}, Exempt: netstate.NormalizePrefixes(in.Policy.P2P.Exempt)}
	switch {
	case s.Empty():
		t.Fatal("egress and guard off removed the p2p part")
	case s.Classify.Classifies() || len(s.Classify.Exits) > 0 || len(s.Rules) > 0 || s.DNS.Enabled():
		t.Fatalf("a p2p-only state classifies: %+v", s)
	case !reflect.DeepEqual(s.P2P, want):
		t.Fatalf("p2p = %+v", s.P2P)
	}

	in.Policy.P2P.Mode = policy.ModeObserve
	if s := plan(t, in); !s.P2P.Observe {
		t.Fatal("observe flag not set")
	}
	in.Policy.P2P.Mode = policy.ModeOff
	if s := plan(t, in); !reflect.DeepEqual(s, netstate.State{}) {
		t.Fatalf("everything off still owns: %+v", s)
	}
}

// A guard list that did not resolve guards nothing and blocks nothing else.
func TestPlanGuardFailsOpenPerList(t *testing.T) {
	in := input()
	delete(in.Ranges, "scanners")
	s := plan(t, in)
	for _, set := range s.Classify.Sets {
		if strings.HasPrefix(set.Name, "scanners_") && len(set.Prefixes) != 0 {
			t.Fatalf("unresolved guard list has ranges: %+v", set)
		}
	}
	if len(s.Guard.Rules) != 2 || !s.Classify.Classifies() {
		t.Fatalf("state = %+v", s)
	}
}

// A list both parts use is one set, strict as the egress needs it.
func TestPlanGuardSharesEgressSets(t *testing.T) {
	in := input()
	in.Policy.Guard.Rules[0].Lists = []string{"ru_ip"}
	s := plan(t, in)
	n := 0
	for _, set := range s.Classify.Sets {
		if set.Name == "ru_ip_4" {
			n++
		}
	}
	if n != 1 || s.Guard.Rules[0].Set != "ru_ip_4" {
		t.Fatalf("sets %+v guard %+v", s.Classify.Sets, s.Guard)
	}
	delete(in.Ranges, "ru_ip")
	if _, err := planner.Plan(in); !errors.Is(err, planner.ErrUnresolvedList) {
		t.Fatalf("shared list unresolved: %v", err)
	}
}

func TestPlanDetectedUplinkUsedWhenNotConfigured(t *testing.T) {
	in := input()
	in.Policy.Uplinks = nil
	in.Uplinks = []string{"eth0"}
	if got := plan(t, in).Classify.Uplinks; !reflect.DeepEqual(got, []string{"eth0"}) {
		t.Fatalf("uplinks = %v", got)
	}

	in.Uplinks = nil
	if _, err := planner.Plan(in); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("no uplink: want ErrInvalid, got %v", err)
	}
}

func TestPlanNormalizesListenPorts(t *testing.T) {
	got := plan(t, input()).Classify.Listen
	want := netstate.Ports{TCP: []uint16{22, 443}, UDP: []uint16{8851}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listen = %+v, want %+v", got, want)
	}
}

func TestListSizes(t *testing.T) {
	got := planner.ListSizes(plan(t, input()))
	want := map[string]int{"ru_ip": len(testsupport.RURanges), "scanners": len(testsupport.ScannerRanges)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListSizes = %v, want %v", got, want)
	}

	// A list whose own name ends like a family suffix keeps its name.
	in := input()
	in.Policy.Lists[0].Name = "net_6"
	in.Policy.Rules[0].Lists[0] = "net_6"
	in.Ranges = map[string][]netip.Prefix{"net_6": testsupport.RURanges}
	if got := planner.ListSizes(plan(t, in)); got["net_6"] != len(testsupport.RURanges) {
		t.Fatalf("ListSizes = %v, want net_6: %d", got, len(testsupport.RURanges))
	}
}

func TestPlanResolver(t *testing.T) {
	s := plan(t, input())
	want := netstate.DNSState{
		Port:      5353,
		Upstreams: []netip.AddrPort{testsupport.DNSUpstream},
		// The list goes through an exit, which carries IPv4 only: its
		// domains are answered without IPv6 addresses.
		Sets: []netstate.DomainSet{{Set4: "ru_suffix_d4", Set6: "ru_suffix_d6", Domains: testsupport.RUSuffixes, NoAAAA: true}},
	}
	if !reflect.DeepEqual(s.DNS, want) || s.Classify.DNSPort != 5353 {
		t.Fatalf("dns = %+v, port %d", s.DNS, s.Classify.DNSPort)
	}
	// In observe nothing is blocked, so the answers stay as they are.
	observe := input()
	observe.Policy.Mode = policy.ModeObserve
	if s := plan(t, observe); s.DNS.Sets[0].NoAAAA {
		t.Fatal("observe drops IPv6 addresses")
	}
	// The resolver's own queries must not be classified.
	upstream := testsupport.DNSUpstream.Addr()
	if !slices.ContainsFunc(s.Classify.Exempt, func(p netip.Prefix) bool { return p.Contains(upstream) }) {
		t.Fatal("dns upstream is not exempt")
	}

	// A domain list without domains would leave its sets silently empty.
	in := input()
	in.Domains = nil
	if _, err := planner.Plan(in); !errors.Is(err, planner.ErrUnresolvedList) {
		t.Fatalf("no domains: want ErrUnresolvedList, got %v", err)
	}
}

// While the resolver does not answer, IPv4 no list matched goes the way the
// policy sends its domain lists — the first one by rule precedence that does
// not leave directly. Observe changes no traffic and fails nothing over.
func TestPlanFailover(t *testing.T) {
	s := plan(t, input())
	if s.Classify.Failover != netstate.VerdictExit(0) {
		t.Fatalf("failover = %+v, want the domain list's exit", s.Classify.Failover)
	}
	down := input()
	down.Resolver.Up = false
	if d := plan(t, down); d.Health.ResolverUp || !d.Classify.FailoverActive(d.Health) {
		t.Fatalf("resolver down: up %t, failover active %t", d.Health.ResolverUp, d.Classify.FailoverActive(d.Health))
	}

	observe := input()
	observe.Policy.Mode = policy.ModeObserve
	if s := plan(t, observe); s.Classify.HasFailover() {
		t.Fatalf("observe fails over: %+v", s.Classify.Failover)
	}

	// With two exits the first rule over a domain list decides; one sending
	// it directly is skipped: failing over never leaves from the node's own
	// address.
	two := input()
	second := two.Policy.Exits[0]
	second.Name, second.Iface, second.Slot, second.Conf = "warp2", "warp2", 1, "/etc/vnm/exits/warp2/warp2.conf"
	two.Policy.Exits = append(two.Policy.Exits, second)
	for _, name := range []string{"allowed", "other"} {
		two.Policy.Lists = append(two.Policy.Lists, policy.List{Name: name, Suffix: []string{name + ".test"}, Bounds: policy.DefaultBounds})
		two.Domains[name] = []string{name + ".test"}
	}
	two.Policy.Rules = append([]policy.Rule{
		{Lists: []string{"allowed"}, Action: policy.Action{Kind: policy.ActionDirect}},
		{Lists: []string{"other"}, Action: policy.Action{Kind: policy.ActionExit, Exit: "warp2"}, Fallback: policy.ActionBlock},
	}, two.Policy.Rules...)
	if s := plan(t, two); s.Classify.Failover != netstate.VerdictExit(1) {
		t.Fatalf("failover = %+v, want the exit of the first rule not direct", s.Classify.Failover)
	}
}

func TestPlanWithoutDomainListsRunsNoResolver(t *testing.T) {
	in := input()
	in.Policy.Lists = slices.DeleteFunc(in.Policy.Lists, func(l policy.List) bool { return l.Name == "ru_suffix" })
	in.Policy.Rules[0].Lists = []string{"ru_ip"}
	if s := plan(t, in); s.DNS.Enabled() || s.Classify.DNSPort != 0 || s.Classify.HasFailover() {
		t.Fatalf("resolver planned without domain lists: %+v, failover %+v", s.DNS, s.Classify.Failover)
	}
}

// A proxy exit takes its list's IPv4 by its slot's mark, keeps its slot's
// rules — what is not redirected is unreachable — and never gets a route; its
// kernel side carries the port and the fallback verdict. IPv6 of its list is
// blocked and its AAAA dropped, as for a tunnel exit.
func TestPlanProxyExit(t *testing.T) {
	s := plan(t, testsupport.ProxyPlanInput())

	if got := decisionFor(t, s, "ai_d4").Verdict; got != netstate.VerdictExit(1) {
		t.Fatalf("ai_d4 verdict = %+v, want the proxy exit's slot 1", got)
	}
	if got := decisionFor(t, s, "ai_d6").Verdict; got != netstate.VerdictBlock {
		t.Fatalf("ai_d6 verdict = %+v, want block", got)
	}
	var proxy *netstate.Exit
	for i, e := range s.Classify.Exits {
		if e.Slot == 1 {
			proxy = &s.Classify.Exits[i]
		}
	}
	if proxy == nil || proxy.Proxy == nil || proxy.Iface != "" {
		t.Fatalf("exits = %+v, want a proxy exit in slot 1", s.Classify.Exits)
	}
	if *proxy.Proxy != (netstate.ProxyExit{Port: testsupport.ProxyListen, Fallback: netstate.VerdictExit(0)}) {
		t.Fatalf("proxy exit = %+v, want port %d falling back to warp", *proxy.Proxy, testsupport.ProxyListen)
	}
	warpRules, proxyRules := netstate.ExitRules(0), netstate.ExitRules(1)
	if want := append(warpRules[:], proxyRules[:]...); !reflect.DeepEqual(s.Rules, want) {
		t.Fatalf("rules = %+v, want both slots' rules %+v", s.Rules, want)
	}
	if len(s.Routes) != 1 || s.Routes[0].Dev != "warp" {
		t.Fatalf("routes = %+v, want warp's alone", s.Routes)
	}
	for _, d := range s.DNS.Sets {
		if d.Set4 == "ai_d4" && !d.NoAAAA {
			t.Fatalf("the proxy exit's list must drop AAAA: %+v", d)
		}
	}
}

// A proxy exit falling back to block, or one no rule uses, takes block while
// dead; its health is reported in the dead slots like a tunnel's.
func TestPlanProxyExitFallbackAndHealth(t *testing.T) {
	in := testsupport.ProxyPlanInput()
	in.Policy.Rules[1].Fallback, in.Policy.Rules[1].FallbackExit = policy.ActionBlock, ""
	in.Exits["aiproxy"] = planner.ExitStatus{Present: true, Healthy: false}
	s := plan(t, in)
	for _, e := range s.Classify.Exits {
		if e.Proxy != nil && e.Proxy.Fallback != netstate.VerdictBlock {
			t.Fatalf("fallback = %+v, want block", e.Proxy.Fallback)
		}
	}
	if !slices.Equal(s.Health.DeadSlots, []int{1}) {
		t.Fatalf("dead slots = %v, want the proxy exit's", s.Health.DeadSlots)
	}
}

// While the resolver is down, IPv4 no list matched fails over to the first
// exit that is not a proxy exit: a proxy exit relays only what it can name,
// and would take every address of the node.
func TestPlanFailoverSkipsProxyExit(t *testing.T) {
	s := plan(t, testsupport.ProxyPlanInput())
	if s.Classify.Failover != netstate.VerdictExit(0) {
		t.Fatalf("failover = %+v, want warp's exit, never the proxy exit's", s.Classify.Failover)
	}
}

// Tunnel clients' encrypted DNS is refused only where a resolver runs; the
// DoH resolvers become single-address prefixes.
func TestPlanEncryptedDNSRefusal(t *testing.T) {
	in := input()
	in.Policy.DNS.RefuseEncrypted = true
	in.Policy.DNS.DoHResolvers = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("::ffff:8.8.8.8")}
	s := plan(t, in)
	want := []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("8.8.8.8/32"), netip.MustParsePrefix("2606:4700:4700::1111/128")}
	if !s.Classify.RefuseEncrypted || !reflect.DeepEqual(s.Classify.DoHResolvers, want) {
		t.Fatalf("refusal = %v %v, want %v", s.Classify.RefuseEncrypted, s.Classify.DoHResolvers, want)
	}
	in.Policy.Mode = policy.ModeOff
	in.Policy.Guard.Mode = policy.ModeEnforce
	if s := plan(t, in); s.Classify.RefuseEncrypted {
		t.Fatal("encrypted DNS refused with the egress off")
	}
}

// With the proxy exit's rule the only one over domain lists, IPv4 is failed
// over to the proxy exit's fallback while the resolver is down — never left
// without failover, and never sent to the proxy exit itself.
func TestPlanFailoverTakesTheProxyFallback(t *testing.T) {
	in := testsupport.ProxyPlanInput()
	in.Policy.Rules[0].Lists = []string{"ru_ip"} // RU by addresses only
	delete(in.Domains, "ru_suffix")
	if s := plan(t, in); s.Classify.Failover != netstate.VerdictExit(0) {
		t.Fatalf("failover = %+v, want the proxy exit's fallback, warp", s.Classify.Failover)
	}
	in.Policy.Rules[1].Fallback, in.Policy.Rules[1].FallbackExit = policy.ActionBlock, ""
	if s := plan(t, in); s.Classify.Failover != netstate.VerdictBlock {
		t.Fatalf("failover = %+v, want block, the proxy exit's fallback", s.Classify.Failover)
	}
}
