package proxyexit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/lib4u/vnm/internal/domain/netstate"
	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/infrastructure/sockmark"
	"github.com/lib4u/vnm/internal/usecase/exits"
)

const (
	// probeTimeout bounds one probe: CONNECT through the upstream, then TLS
	// and the request to the probe URL.
	probeTimeout = 15 * time.Second
	// maxProbeBody caps what is read of the probe answer.
	maxProbeBody = 64 << 10
)

// ErrUnexpected means the upstream relayed an answer, but not the expected
// one.
var ErrUnexpected = errors.New("probe answer through the upstream does not match")

// ErrRelayDown means the exit's relay does not listen or has no upstream:
// redirected connections would be refused, however well the upstream
// answers.
var ErrRelayDown = errors.New("proxy exit relay is not serving")

// Prober checks a proxy exit the way its traffic goes: its relay serving, and
// the probe URL fetched through the upstream, the upstream resolving the
// probe host itself.
type Prober struct {
	roots *x509.CertPool
	// dial connects to the upstream.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// ready reports whether an exit's relay serves.
	ready func(name string) bool
}

var _ exits.ProxyProber = (*Prober)(nil)

// NewProber returns a Prober whose sockets bypass the classification; relays
// says whether an exit's relay serves. roots nil trusts the system pool.
func NewProber(roots *x509.CertPool, relays interface{ Ready(string) bool }) *Prober {
	dialer := &net.Dialer{Control: sockmark.Control(netstate.BypassBit)}
	// IPv4, as the relay dials the upstream: a probe over another way would
	// vouch for a path the relay does not take.
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}
	return &Prober{roots: roots, dial: dial, ready: relays.Ready}
}

// Ready reports ErrRelayDown while the exit's relay does not serve.
func (p *Prober) Ready(e policy.Exit) error {
	if !p.ready(e.Name) {
		return ErrRelayDown
	}
	return nil
}

// Probe fetches the exit's probe URL through its upstream and matches the
// body. An upstream file that cannot be read fails the probe: no traffic of
// the exit could pass either.
func (p *Prober) Probe(ctx context.Context, e policy.Exit) error {
	if e.Proxy == nil {
		return fmt.Errorf("exit %q is not a proxy exit", e.Name)
	}
	up, err := LoadUpstream(e.Proxy.UpstreamFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	header := http.Header{}
	if up.Auth != "" {
		header.Set("Proxy-Authorization", up.Auth)
	}
	client := &http.Client{
		Transport: &http.Transport{
			// The credentials travel in the header, never in a URL an error
			// could quote.
			Proxy:              http.ProxyURL(&url.URL{Scheme: "http", Host: up.Addr}),
			ProxyConnectHeader: header,
			DialContext:        p.dial,
			TLSClientConfig:    &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives:  true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.Health.URL.String(), nil)
	if err != nil {
		return fmt.Errorf("probe request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("probe %s through the upstream: %w", e.Health.URL.Hostname(), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if err != nil {
		return fmt.Errorf("read probe answer: %w", err)
	}
	if !e.Health.Expect.Match(body) {
		return fmt.Errorf("%w: status %s", ErrUnexpected, resp.Status)
	}
	return nil
}
