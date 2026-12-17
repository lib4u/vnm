// Package proxyexit relays the connections the kernel redirects to a proxy
// exit (policy.ExitProxy) to the exit's upstream HTTP proxy.
//
// The kernel sends a proxy exit's TCP connections to a local port. The relay
// reads, without consuming it, what names the destination — the server name
// of a TLS ClientHello, the Host of a plain HTTP request. A name that a
// domain of the exit's lists covers is asked of the upstream, CONNECT
// name:port: an upstream that reaches the internet over IPv6 only resolves the
// name itself, where the address the client dialled would be IPv4. Then it
// copies both ways; the client's TLS passes through untouched.
//
// A name of another proxy exit's lists goes to that exit's upstream, as if
// the kernel had sent it there: the lists of all of them resolve to the same
// addresses, and the first exit's decision takes the connection.
//
// Anything else is passed to the original destination with netstate.PassBit:
// the kernel classifies it with the proxy decisions skipped, so it leaves the
// way the rest of the policy sends it, as before the proxy exit — the lists
// resolve to addresses, and a CDN — Google's — serves many other names on each
// of them. Only a name of the lists the upstream cannot take goes through the
// exit's fallback (refused when that is block): a listed name never leaves
// directly.
//
// The relays run inside the agent: an agent restart cuts the connections they
// carry, and clients reconnect.
package proxyexit

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/infrastructure/sockmark"
	"github.com/lib4u/vnm/internal/usecase/agent"
)

// MaxConnections bounds the connections one proxy exit relays at once; past
// it new ones are closed at once.
const MaxConnections = 4096

// Server runs one relay per proxy exit.
type Server struct {
	// listen opens a relay's listener.
	listen func(port uint16) (net.Listener, error)
	// dial and origDst are the relays' (see relay).
	dial    func(ctx context.Context, addr string, mark uint32) (net.Conn, error)
	origDst func(net.Conn) (netip.AddrPort, error)

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	running map[string]*listener
	// relays are the running relays in the order of the routes, shared with
	// each of them (relay.peers).
	relays atomic.Pointer[[]*relay]
	// stats outlive a relay's listener, so a port change does not reset
	// what monitoring reads as monotonic counters.
	stats map[string]*counters
}

type listener struct {
	exit  policy.Exit
	ln    net.Listener
	relay *relay
}

var _ agent.Proxies = (*Server)(nil)

// New returns a Server that listens on all IPv4 addresses — the kernel
// redirects to the address of the interface a connection came in on — and
// marks its own sockets: the bypass bit keeps them out of the
// classification, an exit's mark beside it sends a passed connection
// through that exit.
func New() *Server {
	return newServer(
		func(port uint16) (net.Listener, error) {
			return net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(int(port))))
		},
		func(ctx context.Context, addr string, mark uint32) (net.Conn, error) {
			d := &net.Dialer{Timeout: dialTimeout, Control: sockmark.Control(mark)}
			return d.DialContext(ctx, "tcp4", addr)
		},
		originalDst,
	)
}

func newServer(
	listen func(uint16) (net.Listener, error),
	dial func(context.Context, string, uint32) (net.Conn, error),
	origDst func(net.Conn) (netip.AddrPort, error),
) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		listen: listen, dial: dial, origDst: origDst,
		ctx: ctx, cancel: cancel,
		running: map[string]*listener{}, stats: map[string]*counters{},
	}
}

// Update makes the relays serve exactly these routes. Each exit's upstream
// file is read again; one that cannot be read keeps the upstream it had, or
// sends nothing to an upstream until it can. Errors of individual exits are
// returned together and never stop the others.
func (s *Server) Update(routes []agent.ProxyRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wanted := map[string]bool{}
	for _, rt := range routes {
		if rt.Exit.IsProxy() && rt.Exit.Proxy != nil {
			wanted[rt.Exit.Name] = true
		}
	}
	// First stop the relays no longer wanted: an exit taking over another's
	// port must find it free.
	for name, l := range s.running {
		if !wanted[name] {
			_ = l.ln.Close()
			delete(s.running, name)
		}
	}
	var errs []error
	for _, rt := range routes {
		if !wanted[rt.Exit.Name] {
			continue
		}
		if err := s.ensure(rt); err != nil {
			errs = append(errs, fmt.Errorf("proxy exit %q: %w", rt.Exit.Name, err))
		}
	}
	relays := make([]*relay, 0, len(s.running))
	for _, rt := range routes {
		if l, ok := s.running[rt.Exit.Name]; ok && !slices.Contains(relays, l.relay) {
			relays = append(relays, l.relay)
		}
	}
	s.relays.Store(&relays)
	return errors.Join(errs...)
}

// ensure starts the exit's relay, or moves it to a new port, and gives it
// its route.
func (s *Server) ensure(rt agent.ProxyRoute) error {
	e := rt.Exit
	l, ok := s.running[e.Name]
	if ok && l.exit.Proxy.Listen != e.Proxy.Listen {
		_ = l.ln.Close()
		delete(s.running, e.Name)
		ok = false
	}
	next := &route{domains: newDomainSet(rt.Domains), fallback: rt.Fallback}
	up, loadErr := LoadUpstream(e.Proxy.UpstreamFile)
	switch {
	case loadErr == nil:
		next.upstream = &up
	case ok:
		next.upstream = l.relay.route.Load().upstream
	}
	if ok {
		l.exit = e
		l.relay.route.Store(next)
		return loadErr
	}

	ln, err := s.listen(e.Proxy.Listen)
	if err != nil {
		return errors.Join(fmt.Errorf("listen on port %d: %w", e.Proxy.Listen, err), loadErr)
	}
	stats, ok := s.stats[e.Name]
	if !ok {
		stats = &counters{}
		s.stats[e.Name] = stats
	}
	r := &relay{name: e.Name, stats: stats, dial: s.dial, origDst: s.origDst, slots: make(chan struct{}, MaxConnections), peers: &s.relays}
	r.route.Store(next)
	s.running[e.Name] = &listener{exit: e, ln: ln, relay: r}
	go s.accept(ln, r)
	return loadErr
}

// acceptBackoff bounds the pause after a failed accept — out of file
// descriptors, say — so the loop does not spin.
const acceptBackoff = time.Second

// accept serves a listener until it is closed.
func (s *Server) accept(ln net.Listener, r *relay) {
	pause := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(pause)
			pause = min(2*pause, acceptBackoff)
			continue
		}
		pause = 5 * time.Millisecond
		go r.serve(s.ctx, c)
	}
}

// Ready reports whether the exit's relay listens and has an upstream: only
// then can a redirected connection be relayed. The probe goes to the
// upstream directly, so it cannot tell.
func (s *Server) Ready(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.running[name]
	return ok && l.relay.route.Load().upstream != nil
}

// Stats returns what each running relay relayed since the server started.
// A relay paused a while keeps its counts — monitoring reads them as
// monotonic — and reports them again once it runs; one gone reports nothing.
func (s *Server) Stats() map[string]agent.ProxyStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]agent.ProxyStats, len(s.running))
	for name := range s.running {
		c := s.stats[name]
		c.mu.Lock()
		failures := maps.Clone(c.failures)
		c.mu.Unlock()
		out[name] = agent.ProxyStats{
			Connections: c.connections.Load(),
			Active:      c.active.Load(),
			Relayed:     c.relayed.Load(),
			Passed:      c.passed.Load(),
			Failures:    failures,
			BytesUp:     c.up.Load(),
			BytesDown:   c.down.Load(),
		}
	}
	return out
}

// Close stops every relay; the connections they carry are cut.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, l := range s.running {
		_ = l.ln.Close()
		delete(s.running, name)
	}
	s.cancel()
	return nil
}
