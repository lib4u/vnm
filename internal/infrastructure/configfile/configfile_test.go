package configfile_test

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lib4u/vnm/internal/domain/policy"
	"github.com/lib4u/vnm/internal/infrastructure/configfile"
)

// The shipped config must load: it is what the installer puts on every node.
func TestShippedConfigLoads(t *testing.T) {
	cfg, err := configfile.Load(filepath.Join("..", "..", "..", "configs", "vnm.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Mode != policy.ModeObserve {
		t.Errorf("a new node must start in observe, got mode %d", cfg.Mode)
	}
	ruIP, _ := cfg.List("ru_ip")
	if ruIP.Bounds != (policy.Bounds{Min: 5000, Max: 100000, MaxChange: 0.5}) {
		t.Errorf("ru_ip bounds = %+v", ruIP.Bounds)
	}
	domains, _ := cfg.List("ru_domain")
	if domains.Bounds != policy.DefaultBounds {
		t.Errorf("a list without bounds must get the defaults, got %+v", domains.Bounds)
	}
	if cfg.Guard.Mode != policy.ModeOff || len(cfg.Guard.Rules) != 1 {
		t.Errorf("the shipped guard must be present and off, got %+v", cfg.Guard)
	}
	if gov, _ := cfg.List("gov_networks"); gov.Checksum != policy.ChecksumNone {
		t.Errorf("gov_networks = %+v", gov)
	}
	warp, _ := cfg.Exit("warp")
	if r := warp.Renew; r == nil || r.After != 15*time.Minute || r.Every != time.Hour || r.Command[0] != "/usr/local/bin/vnm" {
		t.Errorf("warp renew = %+v", warp.Renew)
	}
	rule := cfg.Rules[0]
	if rule.Action != (policy.Action{Kind: policy.ActionExit, Exit: "warp"}) || rule.Fallback != policy.ActionBlock {
		t.Errorf("rule = %+v", rule)
	}
}

const minimal = `
version: 1
mode: enforce
geo: { geoip: "https://geo.example.test/geoip.dat" }
exits:
  - name: warp
    slot: 0
    iface: warp
    conf: /etc/vnm/exits/warp/warp.conf
    endpoints: ["162.159.192.1:2408"]
    health: { url: "https://www.cloudflare.com/cdn-cgi/trace", expect: "warp=on" }
lists:
  - name: ru_ip
    ip: ["geoip:ru"]
policy:
  - lists: [ru_ip]
    action: exit:warp
    fallback: block
`

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"unknown key — a typo must not be silently ignored", [2]string{"mode: enforce", "mode: enforce\nmodes: off"}, "modes"},
		{"unknown mode", [2]string{"mode: enforce", "mode: strict"}, "mode \"strict\""},
		{"unknown source kind", [2]string{`"geoip:ru"`, `"asn:12389"`}, "source \"asn:12389\""},
		{"bad endpoint", [2]string{`"162.159.192.1:2408"`, `"engage.cloudflareclient.com:2408"`}, "endpoint"},
		{"plain http probe", [2]string{"https://www.cloudflare.com", "http://www.cloudflare.com"}, "must be https with a host"},
		{"bad action", [2]string{"action: exit:warp", "action: tunnel"}, "action \"tunnel\""},
		{"direct fallback", [2]string{"fallback: block", "fallback: direct"}, "is not block or exit:<name>"},
		{"domain validation still runs", [2]string{"slot: 0", "slot: 7"}, "outside 0..4"},
		{"argument after direct", [2]string{"action: exit:warp", "action: direct:warp"}, `action "direct:warp"`},
		{"argument after block", [2]string{"action: exit:warp", `action: "block:"`}, `action "block:"`},
		{"exit without a name", [2]string{"action: exit:warp", `action: "exit:"`}, `action "exit:"`},
		{"second document", [2]string{"version: 1", "version: 1\n---\nmode: off"}, "more than one YAML document"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(minimal, tt.replace[0], tt.replace[1], 1)
			_, err := configfile.Parse([]byte(data))
			if !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %v", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}

func TestParseMinimal(t *testing.T) {
	if _, err := configfile.Parse([]byte(minimal)); err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

// guarded is minimal with a guard list and a guard.
var guarded = strings.Replace(minimal, "policy:\n", `  - name: scanners
    ip: ["url:https://lists.example.test/antiscanner.list"]
    checksum: none
    refresh: 12h
    bounds: { min: 50, max: 5000, max_change: 0.5 }
policy:
`, 1) + `guard:
  mode: observe
  rules:
    - lists: [scanners]
      action: drop
      log: true
`

func TestParseGuard(t *testing.T) {
	cfg, err := configfile.Parse([]byte(guarded))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := policy.Guard{
		Mode:  policy.ModeObserve,
		Rules: []policy.GuardRule{{Lists: []string{"scanners"}, Action: policy.GuardDrop, Log: true}},
	}
	if !reflect.DeepEqual(cfg.Guard, want) {
		t.Fatalf("guard = %+v", cfg.Guard)
	}
	scanners, _ := cfg.List("scanners")
	if scanners.Checksum != policy.ChecksumNone || scanners.Refresh != 12*time.Hour {
		t.Fatalf("list = %+v", scanners)
	}
}

// A file without a guard section, or a section without a mode, guards
// nothing: the guard is never on by default.
func TestGuardIsOffByDefault(t *testing.T) {
	for _, data := range []string{minimal, strings.Replace(guarded, "  mode: observe\n", "", 1)} {
		cfg, err := configfile.Parse([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Guard.Mode != policy.ModeOff {
			t.Fatalf("guard mode = %s", cfg.Guard.Mode)
		}
	}
}

// A file without a p2p section, or a section without a mode, refuses nothing;
// a section without a signature list refuses every signature there is.
func TestParseP2P(t *testing.T) {
	ban := policy.Ban{Threshold: policy.DefaultBanThreshold, Window: policy.DefaultBanWindow, TTL: policy.DefaultBanTTL}
	tests := []struct {
		name string
		data string
		want policy.P2P
	}{
		{"absent", minimal, policy.P2P{Mode: policy.ModeOff, Signatures: policy.Signatures, Ban: ban}},
		{"mode only", minimal + "p2p:\n  mode: observe\n", policy.P2P{Mode: policy.ModeObserve, Signatures: policy.Signatures, Ban: ban}},
		{"listed", minimal + "p2p:\n  mode: enforce\n  signatures: [utp_syn, dht]\n",
			policy.P2P{Mode: policy.ModeEnforce, Signatures: []policy.Signature{policy.SignatureUTPSyn, policy.SignatureDHT}, Ban: ban}},
		{"ndpi and ban", minimal + "p2p:\n  mode: observe\n  ndpi: {}\n  ban: { threshold: 30, window: 10m, ttl: 1h, scope: non_web }\n",
			policy.P2P{Mode: policy.ModeObserve, Signatures: policy.Signatures,
				NDPI: policy.NDPI{Enabled: true, Socket: policy.DefaultNDPISocket, PeerTTL: policy.DefaultPeerTTL},
				Ban:  policy.Ban{Threshold: 30, Window: 10 * time.Minute, TTL: time.Hour, NonWeb: true}}},
		{"ndpi off", minimal + "p2p:\n  mode: observe\n  ndpi: { enabled: false }\n",
			policy.P2P{Mode: policy.ModeObserve, Signatures: policy.Signatures,
				NDPI: policy.NDPI{Socket: policy.DefaultNDPISocket, PeerTTL: policy.DefaultPeerTTL}, Ban: ban}},
		{"exempt", minimal + "p2p:\n  mode: enforce\n  exempt: [203.0.113.0/24, \"2001:db8::/32\"]\n",
			policy.P2P{Mode: policy.ModeEnforce, Signatures: policy.Signatures, Ban: ban,
				Exempt: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := configfile.Parse([]byte(tt.data))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !reflect.DeepEqual(cfg.P2P, tt.want) {
				t.Fatalf("p2p = %+v, want %+v", cfg.P2P, tt.want)
			}
		})
	}
}

func TestParseP2PRejects(t *testing.T) {
	for name, tail := range map[string]string{
		"unknown signature": "p2p:\n  mode: observe\n  signatures: [utp, dht]\n",
		"bad mode":          "p2p:\n  mode: strict\n",
		"unknown key":       "p2p:\n  mode: observe\n  dpi: true\n",
		"bad ban scope":     "p2p:\n  mode: observe\n  ban: { scope: some }\n",
		"ban threshold one": "p2p:\n  mode: observe\n  ban: { threshold: 1 }\n",
		"relative socket":   "p2p:\n  mode: observe\n  ndpi: { socket: ndpid.sock }\n",
		"bad exempt":        "p2p:\n  mode: observe\n  exempt: [203.0.113.0/33]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := configfile.Parse([]byte(minimal + tail)); !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("error %v, want ErrInvalid", err)
			}
		})
	}
}

func TestParseGuardRejects(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"checksum none without bounds", [2]string{"    bounds: { min: 50, max: 5000, max_change: 0.5 }\n", ""}, "needs bounds min and max of its own"},
		{"checksum none with empty bounds", [2]string{"bounds: { min: 50, max: 5000, max_change: 0.5 }", "bounds: {}"}, "needs bounds min and max of its own"},
		{"explicit zero max_change", [2]string{"max_change: 0.5 }", "max_change: 0 }"}, "bounds"},
		{"unknown checksum", [2]string{"checksum: none", "checksum: md5"}, `checksum "md5"`},
		{"bad refresh", [2]string{"refresh: 12h", "refresh: daily"}, `refresh "daily"`},
		{"bad guard action", [2]string{"action: drop", "action: ban"}, `action "ban" is not drop or reject`},
		{"bad guard mode", [2]string{"mode: observe", "mode: strict"}, `mode "strict"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(guarded, tt.replace[0], tt.replace[1], 1)
			_, err := configfile.Parse([]byte(data))
			if !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v does not mention %q", err, tt.want)
			}
		})
	}
}

// withProxy is minimal with a proxy exit taking an AI list ahead of the RU
// rule, falling back to the warp exit.
var withProxy = "dns: { port: 5353, upstreams: [\"1.1.1.1:53\"] }\n" + strings.Replace(strings.Replace(minimal, "lists:\n", `  - name: aiproxy
    kind: proxy
    slot: 1
    listen: 12080
    upstream_file: /etc/vnm/exits/aiproxy/upstream
    health: { url: "https://www.gstatic.com/generate_204", expect: "^$" }
lists:
  - name: ai
    suffix: [gemini.google.com]
`, 1), "policy:\n", `policy:
  - lists: [ai]
    action: exit:aiproxy
    fallback: exit:warp
`, 1)

func TestParseProxyExit(t *testing.T) {
	cfg, err := configfile.Parse([]byte(withProxy))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	proxy, ok := cfg.Exit("aiproxy")
	if !ok || !proxy.IsProxy() || proxy.Slot != 1 || proxy.Iface != "" {
		t.Fatalf("proxy exit = %+v", proxy)
	}
	if *proxy.Proxy != (policy.ProxyExit{Listen: 12080, UpstreamFile: "/etc/vnm/exits/aiproxy/upstream"}) {
		t.Fatalf("proxy settings = %+v", *proxy.Proxy)
	}
	if warp, _ := cfg.Exit("warp"); warp.Kind != policy.ExitTunnel {
		t.Fatalf("an exit without a kind must be a tunnel, got %+v", warp.Kind)
	}
	rule := cfg.Rules[0]
	if rule.Action.Exit != "aiproxy" || rule.Fallback != policy.ActionExit || rule.FallbackExit != "warp" {
		t.Fatalf("rule = %+v", rule)
	}
	if got := cfg.Tunnels(); len(got) != 1 || got[0].Name != "warp" {
		t.Fatalf("tunnels = %+v", got)
	}
}

func TestParseRejectsProxy(t *testing.T) {
	tests := []struct {
		name    string
		replace [2]string
		want    string
	}{
		{"unknown kind", [2]string{"kind: proxy", "kind: socks"}, `kind "socks" is not tunnel or proxy`},
		{"fallback to nothing", [2]string{"fallback: exit:warp", `fallback: "exit:"`}, "is not block or exit:<name>"},
		{"fallback direct", [2]string{"fallback: exit:warp", "fallback: direct"}, "is not block or exit:<name>"},
		{"tunnel exit falls back to an exit", [2]string{"    action: exit:warp\n    fallback: block", "    action: exit:warp\n    fallback: exit:aiproxy"},
			"only a proxy exit falls back to another exit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(withProxy, tt.replace[0], tt.replace[1], 1)
			if data == withProxy {
				t.Fatalf("replacement %q not found", tt.replace[0])
			}
			_, err := configfile.Parse([]byte(data))
			if !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v does not mention %q", err, tt.want)
			}
		})
	}
}

func TestParseEncryptedDNSRefusal(t *testing.T) {
	data := strings.Replace(withProxy, `dns: { port: 5353, upstreams: ["1.1.1.1:53"] }`,
		`dns: { port: 5353, upstreams: ["1.1.1.1:53"], refuse_encrypted: true, doh_resolvers: ["1.1.1.1", "2606:4700:4700::1111"] }`, 1)
	cfg, err := configfile.Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !cfg.DNS.RefuseEncrypted || len(cfg.DNS.DoHResolvers) != 2 || cfg.DNS.DoHResolvers[1].String() != "2606:4700:4700::1111" {
		t.Fatalf("dns = %+v", cfg.DNS)
	}
	bad := strings.Replace(data, `"1.1.1.1", "2606`, `"one.one.one.one", "2606`, 1)
	if _, err := configfile.Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "dns doh resolver") {
		t.Fatalf("a name as doh resolver: %v", err)
	}
}

// writeFile puts data into a new file of dir and returns its path.
func writeFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// Both exempt sections take ranges from files, beside ranges written inline:
// a long list stays out of the YAML.
func TestParseExemptFiles(t *testing.T) {
	dir := t.TempDir()
	top := writeFile(t, dir, "exempt.txt", "# management\n198.51.100.7\n\n10.0.0.0/8 # inline comment\n")
	p2p := writeFile(t, dir, "p2p-exempt.txt", "203.0.113.0/24\n2001:db8::/32\n")
	data := minimal + "exempt: [\"file:" + top + "\", 192.0.2.0/24]\n" +
		"p2p:\n  mode: enforce\n  exempt: [\"file:" + p2p + "\"]\n"
	cfg, err := configfile.Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	wantTop := []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.0/24")}
	if !reflect.DeepEqual(cfg.Exempt, wantTop) {
		t.Fatalf("exempt = %v, want %v", cfg.Exempt, wantTop)
	}
	wantP2P := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	if !reflect.DeepEqual(cfg.P2P.Exempt, wantP2P) {
		t.Fatalf("p2p exempt = %v, want %v", cfg.P2P.Exempt, wantP2P)
	}
}

// A range file that is not there, not absolute, malformed or empty makes the
// config invalid: an exempt set must never silently lose its ranges.
func TestParseExemptFileRejects(t *testing.T) {
	dir := t.TempDir()
	bad := writeFile(t, dir, "bad.txt", "203.0.113.0/24\nnot-a-range\n")
	empty := writeFile(t, dir, "empty.txt", "# nothing yet\n\n")
	for name, entry := range map[string]string{
		"relative":   "file:exempt.txt",
		"missing":    "file:" + filepath.Join(dir, "absent.txt"),
		"bad line":   "file:" + bad,
		"no range":   "file:" + empty,
		"empty path": "file:",
	} {
		for section, tail := range map[string]string{
			"exempt":     "exempt: [\"" + entry + "\"]\n",
			"p2p exempt": "p2p:\n  mode: observe\n  exempt: [\"" + entry + "\"]\n",
		} {
			t.Run(name+"/"+section, func(t *testing.T) {
				if _, err := configfile.Parse([]byte(minimal + tail)); !errors.Is(err, policy.ErrInvalid) {
					t.Fatalf("error %v, want ErrInvalid", err)
				}
			})
		}
	}
}

// The version covers the range files: the agent re-plans when one changes,
// and only then.
func TestSourceVersionFollowsRangeFiles(t *testing.T) {
	dir := t.TempDir()
	ranges := writeFile(t, dir, "p2p-exempt.txt", "203.0.113.0/24\n")
	conf := writeFile(t, dir, "config.yaml", minimal+"p2p:\n  mode: enforce\n  exempt: [\"file:"+ranges+"\"]\n")
	src := configfile.NewSource(conf)
	load := func() string {
		t.Helper()
		_, v, err := src.Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		return v
	}
	v1 := load()
	if again := load(); again != v1 {
		t.Fatalf("version changed without a change: %s → %s", v1, again)
	}
	writeFile(t, dir, "p2p-exempt.txt", "203.0.113.0/24\n198.51.100.0/24\n")
	if v2 := load(); v2 == v1 {
		t.Fatal("version did not change with the range file")
	}
}
