// Package proxyrelay runs a proxy exit's relay against a real kernel, inside a
// throwaway network namespace (see testsupport.MainInNetns): a connection the
// kernel redirects reaches the relay, the relay reads its original
// destination and the name the client sent, and asks the upstream for
// CONNECT name:port — the client's TLS passing through untouched.
package proxyrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/infrastructure/proxyexit"
	"github.com/lib4u/vnm/internal/infrastructure/sockmark"
	"github.com/lib4u/vnm/internal/testsupport"
	"github.com/lib4u/vnm/internal/usecase/agent"
)

func TestMain(m *testing.M) {
	os.Exit(testsupport.MainInNetns(m))
}

const (
	// site is the AI site's address; siteName the name its certificate —
	// httptest's, for *.example.com — and the upstream know it by.
	site     = "203.0.113.80"
	siteName = "gemini.example.com"
	// relayPort is where the kernel redirects the site's connections.
	relayPort = 12080
	user      = "u1"
	password  = "p@ss"
)

// upstream is a CONNECT proxy that knows the site by name only — like an
// IPv6-only upstream, which cannot reach the IPv4 address the client dialled.
type upstream struct {
	ln      net.Listener
	mu      sync.Mutex
	targets []string
	auth    []string
}

func startUpstream(t *testing.T) *upstream {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go u.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return u
}

func (u *upstream) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	u.mu.Lock()
	u.targets = append(u.targets, req.Host)
	u.auth = append(u.auth, req.Header.Get("Proxy-Authorization"))
	u.mu.Unlock()
	host, port, _ := net.SplitHostPort(req.Host)
	if host != siteName {
		fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	// The upstream's own connection must bypass the redirect, as the
	// relay's does: the bypass bit is the agent's public contract.
	d := net.Dialer{Control: sockmark.Control(netstate.BypassBit)}
	s, err := d.Dial("tcp4", net.JoinHostPort(site, port))
	if err != nil {
		fmt.Fprint(c, "HTTP/1.1 504 Gateway Timeout\r\n\r\n")
		return
	}
	defer s.Close()
	fmt.Fprint(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { _, _ = io.Copy(s, br); s.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(c, s)
}

func (u *upstream) seen() ([]string, []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.targets...), append([]string(nil), u.auth...)
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// stand brings up the site on a dummy interface and the redirect a proxy
// exit's rules make for the node's own connections — the bypass bit excepted,
// and the pass bit, which skips the proxy decisions.
func stand(t *testing.T) {
	t.Helper()
	testsupport.RequireInNetns(t)
	run(t, "ip", "link", "set", "lo", "up")
	t.Cleanup(func() {
		_ = exec.Command("nft", "delete", "table", "ip", "relaytest").Run()
		_ = exec.Command("ip", "link", "del", "sites").Run()
	})
	run(t, "ip", "link", "add", "sites", "type", "dummy")
	run(t, "ip", "addr", "add", site+"/32", "dev", "sites")
	run(t, "ip", "link", "set", "sites", "up")
	rules := fmt.Sprintf(`table ip relaytest {
	chain out {
		type nat hook output priority -100; policy accept;
		meta mark & 0x%x == 0x%x return
		meta mark & 0x%x == 0x%x return
		ip daddr %s meta l4proto tcp redirect to :%d
	}
}
`, netstate.BypassBit, netstate.BypassBit, netstate.PassBit, netstate.PassBit, site, relayPort)
	path := filepath.Join(t.TempDir(), "rules.nft")
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "nft", "-f", path)
}

// siteServer serves the site's HTTPS and HTTP; its certificate is for
// siteName.
func siteServer(t *testing.T) *x509.CertPool {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.Host)
	})
	tlsSrv := httptest.NewUnstartedServer(handler)
	ln, err := net.Listen("tcp4", site+":443")
	if err != nil {
		t.Fatal(err)
	}
	tlsSrv.Listener = ln
	tlsSrv.StartTLS()
	t.Cleanup(tlsSrv.Close)

	plainLn, err := net.Listen("tcp4", site+":80")
	if err != nil {
		t.Fatal(err)
	}
	plain := &http.Server{Handler: handler}
	go func() { _ = plain.Serve(plainLn) }()
	t.Cleanup(func() { plain.Close() })

	roots := x509.NewCertPool()
	roots.AddCert(tlsSrv.Certificate())
	return roots
}

// route is the relay's route: the site's name listed, the rest passed with
// exit slot 0's mark — routed by the main table here, the stand has no exit.
func route(exit policy.Exit, domains ...string) []agent.ProxyRoute {
	return []agent.ProxyRoute{{Exit: exit, Domains: domains, Fallback: netstate.BypassToExit(0)}}
}

func proxyExit(t *testing.T, up *upstream) policy.Exit {
	t.Helper()
	file := filepath.Join(t.TempDir(), "upstream")
	raw := (&url.URL{Scheme: "http", User: url.UserPassword(user, password), Host: up.ln.Addr().String()}).String()
	if err := os.WriteFile(file, []byte(raw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	health, _ := url.Parse("https://" + siteName + "/")
	return policy.Exit{
		Name: "aiproxy", Kind: policy.ExitProxy, Slot: 1,
		Proxy:  &policy.ProxyExit{Listen: relayPort, UpstreamFile: file},
		Health: policy.Probe{URL: health, Expect: regexp.MustCompile(`^hello `)},
	}
}

// A TLS client dialling the site's address reaches it through the relay and
// the upstream: the relay asks for the name of the ClientHello, with the
// upstream's credentials, and the client's TLS — verified against the site's
// certificate — passes through untouched. A plain HTTP request is asked for by
// its Host.
func TestRelayCarriesRedirectedConnectionsByName(t *testing.T) {
	stand(t)
	roots := siteServer(t)
	up := startUpstream(t)
	srv := proxyexit.New()
	t.Cleanup(func() { srv.Close() })
	if err := srv.Update(route(proxyExit(t, up), siteName)); err != nil {
		t.Fatalf("Update: %v", err)
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				port := "443"
				if ctx.Value(plainKey{}) != nil {
					port = "80"
				}
				return d.DialContext(ctx, "tcp4", net.JoinHostPort(site, port))
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: siteName},
		},
	}
	resp, err := client.Get("https://" + siteName + "/")
	if err != nil {
		t.Fatalf("HTTPS through the relay: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello "+siteName {
		t.Fatalf("HTTPS body = %q", body)
	}

	req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), plainKey{}, true),
		http.MethodGet, "http://"+siteName+"/", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("HTTP through the relay: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello "+siteName {
		t.Fatalf("HTTP body = %q", body)
	}

	targets, auth := up.seen()
	if strings.Join(targets, " ") != siteName+":443 "+siteName+":80" {
		t.Fatalf("upstream asked for %v, want the site by name, port kept", targets)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	for _, a := range auth {
		if a != want {
			t.Fatalf("Proxy-Authorization = %q, want the upstream file's credentials", a)
		}
	}
	// Bytes are counted while the connections are open.
	st := srv.Stats()["aiproxy"]
	if st.Connections != 2 || st.Active != 2 || st.Relayed != 2 || st.Passed != 0 ||
		st.BytesUp == 0 || st.BytesDown == 0 || len(st.Failures) != 0 {
		t.Fatalf("stats with both connections open = %+v", st)
	}
	client.CloseIdleConnections()
	waitFor(t, func() bool { return srv.Stats()["aiproxy"].Active == 0 }, "both relayed connections to end")
	if err := proxyexit.NewProber(roots, srv).Probe(context.Background(), proxyExit(t, up)); err != nil {
		t.Fatalf("probe through the upstream: %v", err)
	}
}

// A name outside the lists — another service on the same address — reaches
// the site the way the rest of the policy sends it (the pass bit), never the
// upstream. A listed name the upstream refuses reaches it through the
// fallback: nothing was sent yet, and the connection takes the fallback
// rather than failing — never a way out past both.
func TestRelayPassesTheRestAndFallsBackOnRefusal(t *testing.T) {
	stand(t)
	roots := siteServer(t)
	up := startUpstream(t)
	srv := proxyexit.New()
	t.Cleanup(func() { srv.Close() })
	if err := srv.Update(route(proxyExit(t, up), "refused.example.com")); err != nil {
		t.Fatalf("Update: %v", err)
	}

	dial := func(name string) error {
		raw, err := net.DialTimeout("tcp4", site+":443", 5*time.Second)
		if err != nil {
			return err
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		return tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: name}).Handshake()
	}
	if err := dial(siteName); err != nil {
		t.Fatalf("a name outside the lists did not reach the site: %v", err)
	}
	if targets, _ := up.seen(); len(targets) != 0 {
		t.Fatalf("upstream asked %v for a name outside the lists", targets)
	}
	// The upstream knows only siteName: it refuses the listed name, and the
	// connection reaches the site through the fallback instead.
	if err := dial("refused.example.com"); err != nil {
		t.Fatalf("a listed name the upstream refused did not take the fallback: %v", err)
	}
	waitFor(t, func() bool {
		st := srv.Stats()["aiproxy"]
		return st.Passed == 2 && st.Relayed == 0 && st.Failures[proxyexit.FailConnect] == 1 && st.Active == 0
	}, "two connections passed, one after the upstream refused it")
}

// A relay that does not serve is not ready, however well the upstream
// answers: its connections would be refused.
func TestProbeRequiresAServingRelay(t *testing.T) {
	stand(t)
	roots := siteServer(t)
	up := startUpstream(t)
	srv := proxyexit.New()
	t.Cleanup(func() { srv.Close() })
	exit := proxyExit(t, up)
	prober := proxyexit.NewProber(roots, srv)
	if err := prober.Ready(exit); !errors.Is(err, proxyexit.ErrRelayDown) {
		t.Fatalf("readiness without a relay = %v, want ErrRelayDown", err)
	}
	if err := srv.Update(route(exit, siteName)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := prober.Ready(exit); err != nil {
		t.Fatalf("readiness with a serving relay = %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

type plainKey struct{}

// With the real kernel, a connection straight to the relay's port (no
// redirect) reports the relay's own address as its original destination and
// is refused — no loop through the fallback back into the relay.
func TestRelayRefusesDirectConnections(t *testing.T) {
	stand(t)
	up := startUpstream(t)
	srv := proxyexit.New()
	t.Cleanup(func() { srv.Close() })
	if err := srv.Update(route(proxyExit(t, up), siteName)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", relayPort), 5*time.Second)
	if err != nil {
		t.Fatalf("dial the relay: %v", err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 16)); err == nil {
		t.Fatalf("read %d bytes from a connection that was not redirected", n)
	}
	c.Close()
	waitFor(t, func() bool {
		st := srv.Stats()["aiproxy"]
		return st.Connections == 1 && st.Failures[proxyexit.FailDestination] == 1 && st.Passed == 0 && st.Active == 0
	}, "the direct connection refused once, nothing passed")
}
