package proxyexit

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/domain/policy"
)

// Timeouts of one relayed connection. Once the upstream accepted it, the
// connection lives as long as its two ends keep it: AI clients hold one for
// a whole session.
const (
	// sniffTimeout is how long a client may take to send what names its
	// destination: a ClientHello comes with the first packet.
	sniffTimeout = 10 * time.Second
	// dialTimeout bounds the connection to the upstream.
	dialTimeout = 10 * time.Second
	// connectTimeout bounds the upstream's answer to CONNECT.
	connectTimeout = 15 * time.Second
)

// Reasons a connection is neither relayed nor passed, as the stats count them.
const (
	FailDestination = "destination" // the original destination is unknown
	FailOverload    = "overload"    // too many connections at once
	FailUpstream    = "upstream"    // no usable upstream
	FailDial        = "dial"        // the upstream did not accept the connection
	FailConnect     = "connect"     // the upstream refused CONNECT
	FailRefused     = "refused"     // no domain of the lists, and the fallback is block
	FailFallback    = "fallback"    // the fallback did not carry the connection
)

// counters are a proxy exit's stats, updated from many connections at once.
type counters struct {
	connections, active, relayed, passed, up, down atomic.Uint64

	mu       sync.Mutex
	failures map[string]uint64
}

func (c *counters) fail(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures == nil {
		c.failures = map[string]uint64{}
	}
	c.failures[reason]++
}

// route is what a relay sends where: the names its upstream gets, and the
// mark those go out with when the upstream cannot take them (zero: refused).
type route struct {
	upstream *Upstream
	domains  domainSet
	fallback uint32
}

// relay is one proxy exit's relay of redirected connections.
type relay struct {
	name  string
	route atomic.Pointer[route]
	stats *counters
	// dial connects with a socket mark: the upstream with the bypass bit —
	// or a connection to it could be sent to the relay itself — a connection
	// the upstream could not take with its fallback's, any other with the
	// pass bit.
	dial func(ctx context.Context, addr string, mark uint32) (net.Conn, error)
	// origDst returns where a redirected connection was bound for.
	origDst func(net.Conn) (netip.AddrPort, error)
	// slots bounds the connections relayed at once.
	slots chan struct{}
	// peers are the relays of every proxy exit, this one included, in the
	// order of the routes: a name of another exit's lists goes to that exit.
	peers *atomic.Pointer[[]*relay]
}

// owner is the relay whose lists cover name: this one when its own do — the
// kernel sent the connection here — else the first peer's that does; nil
// when none does. Google serves the names of every list on the same
// addresses, so a connection lands on whichever exit's decision comes first,
// and a name passed on would skip the other proxy decisions too.
func (r *relay) owner(name string) (*relay, *route) {
	if rt := r.route.Load(); rt.domains.covers(name) {
		return r, rt
	}
	if r.peers == nil {
		return nil, nil
	}
	if peers := r.peers.Load(); peers != nil {
		for _, p := range *peers {
			if rt := p.route.Load(); p != r && rt.domains.covers(name) {
				return p, rt
			}
		}
	}
	return nil, nil
}

// serve relays one redirected connection and closes it: to the upstream of
// the proxy exit whose lists cover its name — through that exit's fallback
// when the upstream cannot take it — and the way the rest of the policy sends
// it when no exit's lists do.
func (r *relay) serve(ctx context.Context, client net.Conn) {
	defer client.Close()
	r.stats.connections.Add(1)
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		r.stats.fail(FailOverload)
		return
	}
	r.stats.active.Add(1)
	defer r.stats.active.Add(^uint64(0))

	dst, err := r.origDst(client)
	if err != nil || !redirected(client, dst) {
		// Only what the kernel redirected is relayed. A connection made to the
		// port itself would have the relay pass it to the relay, in a loop,
		// and anyone reaching the port could use the upstream.
		r.stats.fail(FailDestination)
		return
	}
	in := bufio.NewReaderSize(client, maxHello+recordHeader)
	name := ""
	if sniffedPorts[dst.Port()] {
		_ = client.SetReadDeadline(time.Now().Add(sniffTimeout))
		name = sniff(in)
		_ = client.SetReadDeadline(time.Time{})
	}

	var (
		ex *relay
		rt *route
	)
	if name != "" {
		ex, rt = r.owner(name)
	}
	if ex == nil {
		// Not for any upstream: the rest of the policy decides, the way the
		// connection went before the proxy exits — never a fallback, which
		// stands for an exit being unusable.
		r.pass(ctx, client, in, dst, netstate.PassBit)
		return
	}
	// From here on the connection is the owning exit's: its upstream, its
	// fallback, its stats.
	if rt.upstream == nil {
		// Nothing was sent yet: the connection takes the fallback, as it will
		// once the probe declares the exit dead.
		ex.stats.fail(FailUpstream)
		ex.pass(ctx, client, in, dst, rt.fallback)
		return
	}
	target := net.JoinHostPort(name, strconv.Itoa(int(dst.Port())))
	server, out, reason, err := ex.connect(ctx, *rt.upstream, target)
	if err != nil {
		ex.stats.fail(reason)
		ex.pass(ctx, client, in, dst, rt.fallback)
		return
	}
	defer server.Close()
	ex.stats.relayed.Add(1)
	splice(client, in, server, out, &ex.stats.up, &ex.stats.down)
}

// sniffedPorts are the destination ports whose first bytes name the
// destination — HTTPS and HTTP. Any other is passed on at once: a protocol
// whose server speaks first would wait out the sniff timeout.
var sniffedPorts = map[uint16]bool{443: true, 80: true}

// redirected reports whether a connection reached the relay through the
// kernel's redirect: its original destination is not the relay's own address.
func redirected(c net.Conn, dst netip.AddrPort) bool {
	local, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return false
	}
	unmap := func(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }
	return unmap(local) != unmap(dst)
}

// pass carries a connection to its original destination with a socket mark:
// netstate.PassBit for a name outside the lists, the fallback's for one the
// upstream could not take — refused when that fallback is block (zero).
func (r *relay) pass(ctx context.Context, client net.Conn, in *bufio.Reader, dst netip.AddrPort, mark uint32) {
	if mark == 0 {
		r.stats.fail(FailRefused)
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	server, err := r.dial(dialCtx, dst.String(), mark)
	if err != nil {
		r.stats.fail(FailFallback)
		return
	}
	defer server.Close()
	r.stats.passed.Add(1)
	var up, down atomic.Uint64 // the upstream's bill counts only its own bytes
	splice(client, in, server, bufio.NewReader(server), &up, &down)
}

// connect opens a tunnel to target through the upstream. out reads what the
// upstream sends after its answer.
func (r *relay) connect(ctx context.Context, up Upstream, target string) (net.Conn, *bufio.Reader, string, error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	server, err := r.dial(dialCtx, up.Addr, netstate.BypassBit)
	if err != nil {
		return nil, nil, FailDial, err
	}
	_ = server.SetDeadline(time.Now().Add(connectTimeout))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if up.Auth != "" {
		req += "Proxy-Authorization: " + up.Auth + "\r\n"
	}
	if _, err := io.WriteString(server, req+"\r\n"); err != nil {
		server.Close()
		return nil, nil, FailConnect, err
	}
	out := bufio.NewReader(server)
	resp, err := http.ReadResponse(out, &http.Request{Method: http.MethodConnect})
	if err != nil {
		server.Close()
		return nil, nil, FailConnect, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		server.Close()
		return nil, nil, FailConnect, fmt.Errorf("upstream answered CONNECT with %s", resp.Status)
	}
	_ = server.SetDeadline(time.Time{})
	return server, out, "", nil
}

// splice copies both ways until both directions end. A direction that ends
// cleanly half-closes the other side, so a client waiting for the server's
// last bytes still gets them; one that fails — a reset — closes both, or the
// other direction could wait for good.
func splice(client net.Conn, in *bufio.Reader, server net.Conn, out *bufio.Reader, up, down *atomic.Uint64) {
	var wg sync.WaitGroup
	pipe := func(dst net.Conn, src io.Reader, n *atomic.Uint64) {
		defer wg.Done()
		// Counted as it flows: an AI client holds one connection for a whole
		// session, and a count made at its end would show nothing for hours.
		_, err := io.CopyBuffer(countingWriter{dst, n}, src, make([]byte, copyBuffer))
		if err != nil {
			_ = client.Close()
			_ = server.Close()
			return
		}
		closeWrite(dst)
	}
	wg.Add(2)
	go pipe(server, in, up)
	go pipe(client, out, down)
	wg.Wait()
}

// copyBuffer is the size of each direction's copy buffer.
const copyBuffer = 32 << 10

// countingWriter adds every write to a counter.
type countingWriter struct {
	w io.Writer
	n *atomic.Uint64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(uint64(n))
	return n, err
}

// closeWrite half-closes a TCP connection; anything else is closed.
func closeWrite(c net.Conn) {
	if tc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}

// domainSet holds domains; an entry covers the domain and every name under
// it, as the resolver's lists do.
type domainSet map[string]bool

func newDomainSet(domains []string) domainSet {
	set := make(domainSet, len(domains))
	for _, d := range domains {
		set[policy.NormalizeDomain(d)] = true
	}
	return set
}

// covers reports whether an entry covers name.
func (s domainSet) covers(name string) bool {
	for name != "" {
		if s[name] {
			return true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = rest
	}
	return false
}
