// Package configfile reads the node's policy from /etc/vnm/config.yaml.
//
// Reading is strict: an unknown key, a malformed value or an invalid policy is
// an error, and nothing of a bad file is ever returned — the agent then keeps
// the last good state (ТЗ §7.3).
package configfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/infrastructure/listcache"
)

// Load reads and validates the policy in path.
func Load(path string) (policy.Config, error) {
	cfg, _, err := NewSource(path).Load()
	return cfg, err
}

// Source is the policy file the agent reads on every pass.
type Source struct {
	path string
}

// NewSource returns a Source reading path.
func NewSource(path string) *Source {
	return &Source{path: path}
}

// Load reads and validates the policy. The version is a hash of the file and
// of the range files its exempt sections name, so the agent re-plans when any
// of them changes.
func (s *Source) Load() (policy.Config, string, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return policy.Config{}, "", fmt.Errorf("read config: %w", err)
	}
	cfg, included, err := parse(data, os.ReadFile)
	if err != nil {
		return policy.Config{}, "", err
	}
	h := sha256.New()
	h.Write(data)
	for _, f := range included {
		fmt.Fprintf(h, "\x00%s\x00%d\x00", f.path, len(f.data))
		h.Write(f.data)
	}
	return cfg, hex.EncodeToString(h.Sum(nil)), nil
}

// Parse decodes and validates a policy. The range files its exempt sections
// name ("file:/etc/vnm/exempt.txt") are read from disk.
func Parse(data []byte) (policy.Config, error) {
	cfg, _, err := parse(data, os.ReadFile)
	return cfg, err
}

// includedFile is a range file an exempt section named, as it was read.
type includedFile struct {
	path string
	data []byte
}

func parse(data []byte, read func(string) ([]byte, error)) (policy.Config, []includedFile, error) {
	var dto fileDTO
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&dto); err != nil {
		return policy.Config{}, nil, fmt.Errorf("%w: %w", policy.ErrInvalid, err)
	}
	// A second document would be read by nobody: it is a mistake, not a
	// comment.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return policy.Config{}, nil, fmt.Errorf("%w: the file holds more than one YAML document", policy.ErrInvalid)
	}

	c := converter{read: read}
	cfg, err := c.toDomain(dto)
	if err != nil {
		return policy.Config{}, nil, err
	}
	if err := cfg.Validate(); err != nil {
		return policy.Config{}, nil, err
	}
	return cfg, c.included, nil
}

// converter maps the file to the domain, collecting every malformed value.
type converter struct {
	errs []error
	// read reads a range file an exempt section names.
	read func(string) ([]byte, error)
	// included are the range files read so far, in order.
	included []includedFile
}

func (c *converter) fail(format string, args ...any) {
	c.errs = append(c.errs, fmt.Errorf("%w: %s", policy.ErrInvalid, fmt.Sprintf(format, args...)))
}

func (c *converter) toDomain(dto fileDTO) (policy.Config, error) {
	cfg := policy.Config{
		Version: dto.Version,
		Mode:    c.mode(dto.Mode),
		Uplinks: dto.Uplinks,
		Geo:     policy.GeoFiles{GeoIP: dto.Geo.GeoIP, GeoSite: dto.Geo.GeoSite},
		DNS: policy.DNS{
			Port:            dto.DNS.Port,
			Upstreams:       c.addrPorts("dns upstream", dto.DNS.Upstreams),
			RefuseEncrypted: dto.DNS.RefuseEncrypted,
			DoHResolvers:    c.addrs("dns doh resolver", dto.DNS.DoHResolvers),
		},
		Exempt: c.prefixes("exempt", dto.Exempt),
	}
	for _, e := range dto.Exits {
		cfg.Exits = append(cfg.Exits, c.exit(e))
	}
	for _, l := range dto.Lists {
		cfg.Lists = append(cfg.Lists, c.list(l))
	}
	for i, r := range dto.Policy {
		cfg.Rules = append(cfg.Rules, c.rule(i, r))
	}
	cfg.Guard = c.guard(dto.Guard)
	cfg.P2P = c.p2p(dto.P2P)
	return cfg, errors.Join(c.errs...)
}

// p2p maps the p2p section. Without a mode it is off, like the guard; without
// a signature list it refuses every signature there is.
func (c *converter) p2p(d p2pDTO) policy.P2P {
	out := policy.P2P{Mode: policy.ModeOff, Signatures: slices.Clone(policy.Signatures)}
	if d.Mode != "" {
		out.Mode = c.mode(d.Mode)
	}
	if d.NDPI != nil {
		// A section that is there is on unless it says otherwise.
		out.NDPI = policy.NDPI{Enabled: d.NDPI.Enabled == nil || *d.NDPI.Enabled, Socket: d.NDPI.Socket}
		if out.NDPI.Socket == "" {
			out.NDPI.Socket = policy.DefaultNDPISocket
		}
		out.NDPI.PeerTTL = c.duration("p2p ndpi peer_ttl", d.NDPI.PeerTTL, policy.DefaultPeerTTL)
	}
	out.Exempt = c.prefixes("p2p exempt", d.Exempt)
	out.Ban = policy.Ban{
		Threshold: d.Ban.Threshold,
		Window:    c.duration("p2p ban window", d.Ban.Window, policy.DefaultBanWindow),
		TTL:       c.duration("p2p ban ttl", d.Ban.TTL, policy.DefaultBanTTL),
	}
	if out.Ban.Threshold == 0 {
		out.Ban.Threshold = policy.DefaultBanThreshold
	}
	switch d.Ban.Scope {
	case "", "all":
	case "non_web":
		out.Ban.NonWeb = true
	default:
		c.fail("p2p ban scope %q is not all or non_web", d.Ban.Scope)
	}
	if d.Signatures != nil {
		out.Signatures = nil
		for _, name := range d.Signatures {
			sig, ok := policy.ParseSignature(name)
			if !ok {
				c.fail("p2p signature %q is not one of %v", name, policy.Signatures)
				continue
			}
			out.Signatures = append(out.Signatures, sig)
		}
	}
	return out
}

// guard maps the guard section. A guard without a mode is off: it is never
// switched on by default.
func (c *converter) guard(g guardDTO) policy.Guard {
	out := policy.Guard{Mode: policy.ModeOff}
	if g.Mode != "" {
		out.Mode = c.mode(g.Mode)
	}
	for i, r := range g.Rules {
		rule := policy.GuardRule{Lists: r.Lists, Log: r.Log}
		switch r.Action {
		case "drop":
			rule.Action = policy.GuardDrop
		case "reject":
			rule.Action = policy.GuardReject
		default:
			c.fail("guard rule %d: action %q is not drop or reject", i, r.Action)
		}
		out.Rules = append(out.Rules, rule)
	}
	return out
}

func (c *converter) mode(s string) policy.Mode {
	mode, ok := policy.ParseMode(s)
	if !ok {
		c.fail("mode %q is not one of %v", s, policy.Modes)
	}
	return mode
}

func (c *converter) exit(e exitDTO) policy.Exit {
	out := policy.Exit{
		Name: e.Name, Slot: e.Slot, Iface: e.Iface, Conf: e.Conf,
		Endpoints: c.addrPorts(fmt.Sprintf("exit %q: endpoint", e.Name), e.Endpoints),
	}
	switch e.Kind {
	case "", "tunnel":
	case "proxy":
		out.Kind = policy.ExitProxy
	default:
		c.fail("exit %q: kind %q is not tunnel or proxy", e.Name, e.Kind)
	}
	if e.Listen != 0 || e.UpstreamFile != "" {
		// On a tunnel exit Validate names the reason: proxy settings there.
		out.Proxy = &policy.ProxyExit{Listen: e.Listen, UpstreamFile: e.UpstreamFile}
	}
	if e.Health.URL != "" {
		u, err := url.Parse(e.Health.URL)
		if err != nil {
			c.fail("exit %q: health url %q: %v", e.Name, e.Health.URL, err)
		}
		out.Health.URL = u // scheme and host are the domain's to check
	}
	if r := e.Renew; r != nil {
		out.Renew = &policy.Renew{
			Command: r.Command,
			After:   c.duration(fmt.Sprintf("exit %q: renew after", e.Name), r.After, policy.DefaultRenewAfter),
			Every:   c.duration(fmt.Sprintf("exit %q: renew every", e.Name), r.Every, policy.DefaultRenewEvery),
		}
	}
	if e.Health.Expect != "" {
		re, err := regexp.Compile(e.Health.Expect)
		if err != nil {
			c.fail("exit %q: health expect: %v", e.Name, err)
		} else {
			out.Health.Expect = re
		}
	}
	return out
}

func (c *converter) list(l listDTO) policy.List {
	out := policy.List{
		Name:      l.Name,
		IP:        c.sources(l.Name, l.IP),
		ExtraCIDR: c.prefixes("list "+l.Name, l.ExtraCIDR),
		Domain:    c.sources(l.Name, l.Domain),
		Suffix:    l.Suffix,
		Bounds:    policy.DefaultBounds,
	}
	switch l.Checksum {
	case "", "sha256sum":
	case "none":
		out.Checksum = policy.ChecksumNone
		// Without a checksum only the list's own bounds tell a real list
		// from an error page or a cut-off file; defaults are too loose.
		if b := l.Bounds; b == nil || b.Min == nil || b.Max == nil {
			c.fail("list %q: checksum none needs bounds min and max of its own", l.Name)
		}
	default:
		c.fail("list %q: checksum %q is not sha256sum or none", l.Name, l.Checksum)
	}
	out.Refresh = c.duration(fmt.Sprintf("list %q: refresh", l.Name), l.Refresh, 0)
	if b := l.Bounds; b != nil {
		// A bound left out keeps its default; the others are the file's,
		// zero included — validation rejects what makes no sense.
		setIf(&out.Bounds.Min, b.Min)
		setIf(&out.Bounds.Max, b.Max)
		setIf(&out.Bounds.MaxChange, b.MaxChange)
	}
	return out
}

// duration parses a duration of the file; empty takes the default.
func (c *converter) duration(where, raw string, def time.Duration) time.Duration {
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		c.fail("%s %q: %v", where, raw, err)
	}
	return d
}

func setIf[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

// sourceKinds maps the "kind:" prefix of a source to its kind.
var sourceKinds = map[string]policy.SourceKind{
	"geoip":   policy.SourceGeoIP,
	"geosite": policy.SourceGeoSite,
	"file":    policy.SourceFile,
	"url":     policy.SourceURL,
}

func (c *converter) sources(list string, raw []string) []policy.Source {
	var out []policy.Source
	for _, s := range raw {
		prefix, value, ok := strings.Cut(s, ":")
		kind, known := sourceKinds[prefix]
		if !ok || !known || value == "" {
			c.fail("list %q: source %q must be geoip:, geosite:, file: or url:", list, s)
			continue
		}
		out = append(out, policy.Source{Kind: kind, Value: value})
	}
	return out
}

func (c *converter) addrPorts(where string, raw []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range raw {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			c.fail("%s %q: %v", where, s, err)
			continue
		}
		out = append(out, ap)
	}
	return out
}

func (c *converter) addrs(where string, raw []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil {
			c.fail("%s %q: %v", where, s, err)
			continue
		}
		out = append(out, a)
	}
	return out
}

// prefixes reads ranges written in the file and, for an entry
// "file:/absolute/path", the ranges of that file — one address or range per
// line, "#" comments allowed — so a long list stays out of the YAML. A file
// that is missing, malformed or empty makes the config invalid: an exempt set
// that silently lost its ranges would refuse what it was meant to spare.
func (c *converter) prefixes(where string, raw []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range raw {
		if path, ok := strings.CutPrefix(s, "file:"); ok {
			out = append(out, c.rangeFile(where, path)...)
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			c.fail("%s: range %q: %v", where, s, err)
			continue
		}
		out = append(out, p)
	}
	return out
}

func (c *converter) rangeFile(where, path string) []netip.Prefix {
	if !filepath.IsAbs(path) {
		c.fail("%s: file %q must be an absolute path", where, path)
		return nil
	}
	data, err := c.read(path)
	if err != nil {
		c.fail("%s: %v", where, err)
		return nil
	}
	ranges, err := listcache.ParseRanges(data)
	switch {
	case err != nil:
		c.fail("%s: file %s: %v", where, path, err)
		return nil
	case len(ranges) == 0:
		c.fail("%s: file %s holds no range", where, path)
		return nil
	}
	c.included = append(c.included, includedFile{path: path, data: data})
	return ranges
}

func (c *converter) rule(i int, r ruleDTO) policy.Rule {
	out := policy.Rule{Lists: r.Lists}
	// Only exit takes an argument: "direct:warp" must never read as direct.
	switch kind, exit, hasArg := strings.Cut(r.Action, ":"); {
	case kind == "exit" && exit != "":
		out.Action = policy.Action{Kind: policy.ActionExit, Exit: exit}
	case kind == "block" && !hasArg:
		out.Action = policy.Action{Kind: policy.ActionBlock}
	case kind == "direct" && !hasArg:
		out.Action = policy.Action{Kind: policy.ActionDirect}
	default:
		c.fail("policy %d: action %q is not exit:<name>, block or direct", i, r.Action)
	}
	switch kind, exit, hasArg := strings.Cut(r.Fallback, ":"); {
	case r.Fallback == "":
	case kind == "block" && !hasArg:
		out.Fallback = policy.ActionBlock
	case kind == "exit" && exit != "":
		// Validate decides whether this rule may fall back to that exit.
		out.Fallback, out.FallbackExit = policy.ActionExit, exit
	default:
		c.fail("policy %d: fallback %q is not block or exit:<name>", i, r.Fallback)
	}
	return out
}
