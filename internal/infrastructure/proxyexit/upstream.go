package proxyexit

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// ErrUpstream means a proxy exit's upstream file does not hold a usable URL.
var ErrUpstream = errors.New("proxy upstream is not usable")

// maxUpstreamFile caps what is read of an upstream file: it holds one URL.
const maxUpstreamFile = 4 << 10

// Upstream is a proxy exit's upstream HTTP proxy.
type Upstream struct {
	// Addr is host:port to dial.
	Addr string
	// Auth is the Proxy-Authorization value, "" without credentials.
	Auth string
}

// LoadUpstream reads the upstream URL from a file: http://user:pass@host:port,
// surrounding whitespace ignored. Only plain HTTP proxies are taken: CONNECT
// carries the client's TLS untouched, so nothing is lost.
func LoadUpstream(path string) (Upstream, error) {
	f, err := os.Open(path)
	if err != nil {
		return Upstream{}, fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	defer f.Close()
	buf := make([]byte, maxUpstreamFile+1)
	n, _ := f.Read(buf)
	if n > maxUpstreamFile {
		return Upstream{}, fmt.Errorf("%w: %s is larger than %d bytes", ErrUpstream, path, maxUpstreamFile)
	}
	return ParseUpstream(strings.TrimSpace(string(buf[:n])))
}

// ParseUpstream parses an upstream URL. Its errors never quote the URL: it
// carries the password.
func ParseUpstream(raw string) (Upstream, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Upstream{}, fmt.Errorf("%w: not a URL", ErrUpstream)
	}
	if u.Scheme != "http" {
		return Upstream{}, fmt.Errorf("%w: scheme %q is not http", ErrUpstream, u.Scheme)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || port == "" {
		return Upstream{}, fmt.Errorf("%w: host:port is required", ErrUpstream)
	}
	if strings.ContainsAny(u.Host, " \r\n") || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return Upstream{}, fmt.Errorf("%w: only http://user:password@host:port", ErrUpstream)
	}
	up := Upstream{Addr: u.Host}
	if u.User != nil {
		pass, _ := u.User.Password()
		up.Auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass))
	}
	return up, nil
}
