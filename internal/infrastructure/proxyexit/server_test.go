package proxyexit

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/usecase/agent"
)

func TestParseUpstream(t *testing.T) {
	up, err := ParseUpstream("http://user-country-us:s3cr%40t@ipv6-gw.example.test:50")
	if err != nil {
		t.Fatalf("ParseUpstream: %v", err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user-country-us:s3cr@t"))
	if up.Addr != "ipv6-gw.example.test:50" || up.Auth != want {
		t.Fatalf("upstream = %+v", up)
	}
	if up, err := ParseUpstream("http://198.51.100.7:3128/"); err != nil || up.Auth != "" {
		t.Fatalf("an upstream without credentials = %+v, %v", up, err)
	}
	for _, bad := range []string{
		"socks5://user:hunter2@gw.example.test:1080",
		"https://user:hunter2@gw.example.test:443",
		"http://user:hunter2@gw.example.test",
		"http://user:hunter2@gw.example.test:50/path",
		"http://user:hunter2@gw.example.test:50?q=1",
		"user:hunter2@gw.example.test:50",
		"",
	} {
		_, err := ParseUpstream(bad)
		if !errors.Is(err, ErrUpstream) {
			t.Errorf("ParseUpstream(%q) = %v, want ErrUpstream", bad, err)
			continue
		}
		// The URL carries the password: no error may quote it.
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error %q leaks the password", err)
		}
	}
}

// fakeUpstream answers CONNECT for anything with the given status, then
// echoes what it is sent; it records the CONNECT lines.
type fakeUpstream struct {
	ln      net.Listener
	status  string
	targets chan string
}

func newFakeUpstream(t *testing.T, status string) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{ln: ln, status: status, targets: make(chan string, 16)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				f.targets <- req.Method + " " + req.Host
				fmt.Fprintf(c, "HTTP/1.1 %s\r\n\r\n", f.status)
				_, _ = io.Copy(c, br)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return f
}

// dials records the marks the relay dialled with.
type dials struct {
	mu    sync.Mutex
	marks map[string]uint32
}

func (d *dials) mark(addr string) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.marks[addr]
}

// siteAddr is where every redirected connection of a testServer was bound
// for: HTTP, whose first bytes the relay reads.
var siteAddr = netip.MustParseAddrPort("203.0.113.80:80")

// testServer is a Server on loopback ports whose redirected connections are
// all taken to have been bound for siteAddr; a dial to siteAddr reaches site
// instead. It records each dial's mark.
func testServer(site netip.AddrPort) (*Server, *dials) {
	dialer := &net.Dialer{Timeout: time.Second}
	d := &dials{marks: map[string]uint32{}}
	return newServer(
		func(port uint16) (net.Listener, error) { return net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)) },
		func(ctx context.Context, addr string, mark uint32) (net.Conn, error) {
			d.mu.Lock()
			d.marks[addr] = mark
			d.mu.Unlock()
			if addr == siteAddr.String() && site.IsValid() {
				addr = site.String()
			}
			return dialer.DialContext(ctx, "tcp", addr)
		},
		func(net.Conn) (netip.AddrPort, error) { return siteAddr, nil },
	), d
}

// echoSite stands for the original destination: it answers every line with
// "site <line>".
func echoSite(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				fmt.Fprintf(c, "site %s", line)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func writeUpstream(t *testing.T, path, addr string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("http://u:p@"+addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fallbackMark is the fixture fallback: exit slot 0 with the bypass bit.
const fallbackMark = 0x1ca6c

func proxyRoute(name string, port uint16, file string, fallback uint32, domains ...string) agent.ProxyRoute {
	return agent.ProxyRoute{
		Exit:     policy.Exit{Name: name, Kind: policy.ExitProxy, Proxy: &policy.ProxyExit{Listen: port, UpstreamFile: file}},
		Domains:  domains,
		Fallback: fallback,
	}
}

// roundTrip sends payload to the relay on port and returns the first line
// that comes back.
func roundTrip(t *testing.T, port uint16, payload string) (string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, payload); err != nil {
		return "", err
	}
	return bufio.NewReader(c).ReadString('\n')
}

func request(host string) string { return "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n" }

func TestServerRelaysAndFollowsThePolicy(t *testing.T) {
	up := newFakeUpstream(t, "200 Connection established")
	srv, _ := testServer(netip.AddrPort{})
	t.Cleanup(func() { srv.Close() })
	file := filepath.Join(t.TempDir(), "upstream")
	writeUpstream(t, file, up.ln.Addr().String())
	port := freePort(t)
	rt := proxyRoute("ai", port, file, fallbackMark, "example.test")

	if err := srv.Update([]agent.ProxyRoute{rt}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, err := roundTrip(t, port, request("gemini.example.test")); err != nil || got != "GET / HTTP/1.1\r\n" {
		t.Fatalf("relayed answer = %q, %v — the upstream echoes the request", got, err)
	}
	if got := <-up.targets; got != "CONNECT gemini.example.test:80" {
		t.Fatalf("upstream asked %q, want the Host by name with the original port", got)
	}

	// A missing upstream file keeps the upstream the relay had.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := srv.Update([]agent.ProxyRoute{rt}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("Update with the file gone = %v, want ErrUpstream", err)
	}
	if _, err := roundTrip(t, port, request("gemini.example.test")); err != nil {
		t.Fatalf("relay lost its upstream with its file: %v", err)
	}
	<-up.targets

	// A new port moves the relay; the counters carry on.
	writeUpstream(t, file, up.ln.Addr().String())
	moved := freePort(t)
	if err := srv.Update([]agent.ProxyRoute{proxyRoute("ai", moved, file, fallbackMark, "example.test")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, err := roundTrip(t, port, request("gemini.example.test")); err == nil {
		t.Fatal("the old port still relays")
	}
	if _, err := roundTrip(t, moved, request("gemini.example.test")); err != nil {
		t.Fatalf("the new port does not relay: %v", err)
	}
	<-up.targets
	if st := srv.Stats()["ai"]; st.Connections != 3 || st.Relayed != 3 {
		t.Fatalf("stats after a port change = %+v, want them carried over", st)
	}

	// Gone from the policy: the relay stops.
	if err := srv.Update(nil); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, err := roundTrip(t, moved, request("gemini.example.test")); err == nil {
		t.Fatal("a relay no longer in the policy still relays")
	}
}

// A name no domain of the lists covers — another Google service on the same
// address — and a connection with no name go to the original destination
// with the pass bit, so the kernel sends them the way the rest of the policy
// does — never to the upstream, and never through the fallback, which stands
// for the exit being unusable: not even when the fallback is block.
func TestServerPassesTheRestThroughThePolicy(t *testing.T) {
	up := newFakeUpstream(t, "200 Connection established")
	site := echoSite(t)
	srv, dialled := testServer(site)
	t.Cleanup(func() { srv.Close() })
	file := filepath.Join(t.TempDir(), "upstream")
	writeUpstream(t, file, up.ln.Addr().String())
	port := freePort(t)

	for _, fallback := range []uint32{fallbackMark, 0} {
		if err := srv.Update([]agent.ProxyRoute{proxyRoute("ai", port, file, fallback, "gemini.example.test")}); err != nil {
			t.Fatalf("Update: %v", err)
		}
		for _, payload := range []string{request("www.example.test"), request("example.test"), "hello\n"} {
			got, err := roundTrip(t, port, payload)
			if err != nil || !strings.HasPrefix(got, "site ") {
				t.Fatalf("fallback %#x, %q: answer %q, %v — want the original destination's", fallback, payload, got, err)
			}
		}
		if m := dialled.mark(siteAddr.String()); m != netstate.PassBit {
			t.Fatalf("fallback %#x: passed with mark %#x, want the pass bit %#x", fallback, m, netstate.PassBit)
		}
	}
	if m := dialled.mark(up.ln.Addr().String()); m != 0 {
		t.Fatalf("the upstream was dialled (mark %#x) for names outside the lists", m)
	}
	select {
	case got := <-up.targets:
		t.Fatalf("upstream asked %q for a name outside the lists", got)
	default:
	}
	if st := srv.Stats()["ai"]; st.Passed != 6 || st.Relayed != 0 || st.BytesUp != 0 || st.Failures[FailRefused] != 0 {
		t.Fatalf("stats = %+v, want six passed, nothing refused or billed", st)
	}
}

// Two proxy exits whose lists resolve to the same addresses: whichever relay
// the kernel sent a connection to, its name goes to the upstream of the exit
// whose lists cover it, is counted there, and falls back the way that exit
// does; a name of neither still takes the rest of the policy.
func TestServerHandsANameToTheExitWhoseListsCoverIt(t *testing.T) {
	main := newFakeUpstream(t, "200 Connection established")
	heavy := newFakeUpstream(t, "200 Connection established")
	site := echoSite(t)
	srv, dialled := testServer(site)
	t.Cleanup(func() { srv.Close() })
	dir := t.TempDir()
	mainFile, heavyFile := filepath.Join(dir, "main"), filepath.Join(dir, "heavy")
	writeUpstream(t, mainFile, main.ln.Addr().String())
	writeUpstream(t, heavyFile, heavy.ln.Addr().String())
	mainPort, heavyPort := freePort(t), freePort(t)
	const heavyFallback = 0x1ca6d
	routes := []agent.ProxyRoute{
		proxyRoute("ai", mainPort, mainFile, fallbackMark, "gemini.example.test"),
		proxyRoute("heavy", heavyPort, heavyFile, heavyFallback, "drive.example.test"),
	}
	if err := srv.Update(routes); err != nil {
		t.Fatalf("Update: %v", err)
	}

	for _, port := range []uint16{mainPort, heavyPort} {
		for name, up := range map[string]*fakeUpstream{"gemini.example.test": main, "x.drive.example.test": heavy} {
			if got, err := roundTrip(t, port, request(name)); err != nil || got != "GET / HTTP/1.1\r\n" {
				t.Fatalf("port %d, %s: answer %q, %v — want the upstream's echo", port, name, got, err)
			}
			if got := <-up.targets; got != "CONNECT "+name+":80" {
				t.Fatalf("port %d, %s: upstream asked %q", port, name, got)
			}
		}
		if got, err := roundTrip(t, port, request("www.example.test")); err != nil || !strings.HasPrefix(got, "site ") {
			t.Fatalf("port %d: a name of neither list answered %q, %v — want the original destination's", port, got, err)
		}
	}
	select {
	case got := <-main.targets:
		t.Fatalf("main upstream asked again: %q", got)
	case got := <-heavy.targets:
		t.Fatalf("heavy upstream asked again: %q", got)
	default:
	}
	if m := dialled.mark(siteAddr.String()); m != netstate.PassBit {
		t.Fatalf("a name of neither list passed with mark %#x, want the pass bit", m)
	}
	st := srv.Stats()
	if st["ai"].Relayed != 2 || st["heavy"].Relayed != 2 || st["heavy"].BytesUp == 0 || st["ai"].Passed != 1 || st["heavy"].Passed != 1 {
		t.Fatalf("stats = %+v, want each exit counting its own names wherever they landed", st)
	}

	// The heavy upstream gone: its names take its fallback, from either relay;
	// the main exit's still go to theirs.
	writeUpstream(t, heavyFile, "127.0.0.1:1")
	if err := srv.Update(routes); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, err := roundTrip(t, mainPort, request("drive.example.test")); err != nil || !strings.HasPrefix(got, "site ") {
		t.Fatalf("heavy upstream down: %q, %v — want the fallback's answer", got, err)
	}
	if m := dialled.mark(siteAddr.String()); m != heavyFallback {
		t.Fatalf("fell back with mark %#x, want the heavy exit's %#x", m, heavyFallback)
	}
	if got, err := roundTrip(t, heavyPort, request("gemini.example.test")); err != nil || got != "GET / HTTP/1.1\r\n" {
		t.Fatalf("main exit's name with the heavy upstream down: %q, %v", got, err)
	}
	<-main.targets
	if f := srv.Stats()["heavy"].Failures[FailDial]; f != 1 {
		t.Fatalf("heavy dial failures = %d, want 1", f)
	}
}

// A relay that never had an upstream, and an upstream refusing CONNECT, are
// counted, and the connection takes the fallback instead of failing: nothing
// was sent yet. With block as fallback it is refused.
func TestServerFallsBackWhenTheUpstreamFails(t *testing.T) {
	site := echoSite(t)
	srv, dialled := testServer(site)
	t.Cleanup(func() { srv.Close() })
	port := freePort(t)
	missing := filepath.Join(t.TempDir(), "none")
	if err := srv.Update([]agent.ProxyRoute{proxyRoute("ai", port, missing, fallbackMark, "example.test")}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("Update = %v, want ErrUpstream", err)
	}
	if srv.Ready("ai") {
		t.Fatal("a relay without an upstream reports ready")
	}
	if got, err := roundTrip(t, port, request("gemini.example.test")); err != nil || !strings.HasPrefix(got, "site ") {
		t.Fatalf("without an upstream: %q, %v — want the fallback's answer", got, err)
	}
	if m := dialled.mark(siteAddr.String()); m != fallbackMark {
		t.Fatalf("fell back with mark %#x, want %#x", m, fallbackMark)
	}

	refusing := newFakeUpstream(t, "403 Forbidden")
	file := filepath.Join(t.TempDir(), "upstream")
	writeUpstream(t, file, refusing.ln.Addr().String())
	if err := srv.Update([]agent.ProxyRoute{proxyRoute("ai", port, file, fallbackMark, "example.test")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !srv.Ready("ai") {
		t.Fatal("a listening relay with an upstream reports not ready")
	}
	if got, err := roundTrip(t, port, request("gemini.example.test")); err != nil || !strings.HasPrefix(got, "site ") {
		t.Fatalf("after a refused CONNECT: %q, %v — want the fallback's answer", got, err)
	}
	waitStats(t, srv, func(st agent.ProxyStats) bool {
		return st.Failures[FailUpstream] == 1 && st.Failures[FailConnect] == 1 && st.Passed == 2 && st.Relayed == 0
	})

	if err := srv.Update([]agent.ProxyRoute{proxyRoute("ai", port, file, 0, "example.test")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, _ := roundTrip(t, port, request("gemini.example.test")); got != "" {
		t.Fatalf("block as fallback let %q through after a refused CONNECT", got)
	}
	waitStats(t, srv, func(st agent.ProxyStats) bool { return st.Failures[FailRefused] == 1 })
}

func waitStats(t *testing.T, srv *Server, cond func(agent.ProxyStats) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond(srv.Stats()["ai"]) {
		if time.Now().After(deadline) {
			t.Fatalf("stats = %+v", srv.Stats()["ai"])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDomainSetCovers(t *testing.T) {
	set := newDomainSet([]string{"labs.google", "Gemini.Google.com.", "cloudcode-pa.googleapis.com"})
	for name, want := range map[string]bool{
		"labs.google":                       true,
		"api.labs.google":                   true,
		"gemini.google.com":                 true,
		"x.gemini.google.com":               true,
		"cloudcode-pa.googleapis.com":       true,
		"daily-cloudcode-pa.googleapis.com": false,
		"google.com":                        false,
		"www.google.com":                    false,
		"notlabs.google":                    false,
	} {
		if got := set.covers(name); got != want {
			t.Errorf("covers(%q) = %v, want %v", name, got, want)
		}
	}
}

// A connection made to the relay's port itself — not redirected, its original
// destination the relay's own address — is refused at once and never passed
// on: passing it would dial the relay again, in a loop, and anyone reaching
// the port could use the upstream.
func TestRelayRefusesConnectionsNotRedirected(t *testing.T) {
	var dialledAny atomic.Bool
	srv := newServer(
		func(port uint16) (net.Listener, error) { return net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)) },
		func(context.Context, string, uint32) (net.Conn, error) {
			dialledAny.Store(true)
			return nil, errors.New("must not dial")
		},
		func(c net.Conn) (netip.AddrPort, error) { return netip.ParseAddrPort(c.LocalAddr().String()) },
	)
	t.Cleanup(func() { srv.Close() })
	port := freePort(t)
	up := newFakeUpstream(t, "200 Connection established")
	file := filepath.Join(t.TempDir(), "upstream")
	writeUpstream(t, file, up.ln.Addr().String())
	if err := srv.Update([]agent.ProxyRoute{proxyRoute("ai", port, file, fallbackMark, "example.test")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, _ := roundTrip(t, port, request("gemini.example.test")); got != "" {
		t.Fatalf("a connection to the port itself got %q", got)
	}
	waitStats(t, srv, func(st agent.ProxyStats) bool { return st.Failures[FailDestination] == 1 && st.Active == 0 })
	if dialledAny.Load() {
		t.Fatal("the relay dialled for a connection it was not redirected")
	}
}

// An exit taking over another's port in the same update finds it free: the
// relay no longer wanted stops first.
func TestServerHandsAPortOverInOneUpdate(t *testing.T) {
	srv, _ := testServer(netip.AddrPort{})
	t.Cleanup(func() { srv.Close() })
	port := freePort(t)
	up := newFakeUpstream(t, "200 Connection established")
	file := filepath.Join(t.TempDir(), "upstream")
	writeUpstream(t, file, up.ln.Addr().String())
	if err := srv.Update([]agent.ProxyRoute{proxyRoute("a", port, file, fallbackMark, "example.test")}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := srv.Update([]agent.ProxyRoute{proxyRoute("b", port, file, fallbackMark, "example.test")}); err != nil {
		t.Fatalf("taking over the port: %v", err)
	}
	if !srv.Ready("b") || srv.Ready("a") {
		t.Fatalf("ready a=%v b=%v, want b alone", srv.Ready("a"), srv.Ready("b"))
	}
	if _, ok := srv.Stats()["a"]; ok {
		t.Fatal("a relay no longer running still reports stats")
	}
}
