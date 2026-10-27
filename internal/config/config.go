// Package config loads tempeh's YAML configuration and builds the rule set
// it describes.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/sigma"
)

// Config is the whole configuration file.
type Config struct {
	Listen struct {
		HTTP  string `yaml:"http"`
		HTTPS string `yaml:"https"`
		// ProxyProtocol accepts the PROXY protocol (v1 and v2) from
		// trusted_proxies: a TCP load balancer in front passes on the
		// client address that way and leaves TLS to tempeh, so JA4 and
		// kernel blocking keep working. Connections from those peers must
		// then start with the header; other peers connect as usual.
		ProxyProtocol bool `yaml:"proxy_protocol"`
	} `yaml:"listen"`
	TLS struct {
		Cert       string `yaml:"cert"`
		Key        string `yaml:"key"`
		SelfSigned bool   `yaml:"self_signed"` // generate a certificate if none is configured (testing only)
	} `yaml:"tls"`
	Upstream string `yaml:"upstream"`
	Admin    struct {
		Listen    string `yaml:"listen"`
		TokenFile string `yaml:"token_file"`
		Token     string `yaml:"-"` // from TEMPEH_ADMIN_TOKEN or token_file
		// A read-only token (GET endpoints only), e.g. for Grafana.
		ReadTokenFile string `yaml:"read_token_file"`
		ReadToken     string `yaml:"-"` // from TEMPEH_READ_TOKEN or read_token_file
		// MetricsAuth requires the read (or admin) token on /metrics. Turn it
		// on when stats.prometheus_top is set and anything besides your
		// Prometheus can reach the admin port: the top-N series contain
		// client addresses and request paths.
		MetricsAuth bool `yaml:"metrics_auth"`
	} `yaml:"admin"`

	// Dashboard serves a read-only web page (stats, decisions, bans) on its
	// own listener. It has no login: put it behind an authenticating proxy
	// and never publish it. Empty disables it.
	Dashboard struct {
		Listen string `yaml:"listen"`
	} `yaml:"dashboard"`

	// Cluster runs several workers that share one data directory, for
	// updates without downtime: a load balancer in front keeps each client
	// on one worker and moves it when that worker restarts.
	Cluster struct {
		// Node names this worker (or TEMPEH_NODE): lowercase letters,
		// digits, - and _, starting with a letter. Each worker writes its
		// own event log next to events.path and reads the others', so
		// every worker shows all decisions; bans, rule modes and uploaded
		// Sigma rules are shared through their files. Empty: one worker.
		Node string `yaml:"node"`
		// Sync is how often a worker picks up the others' changes and
		// decisions.
		Sync time.Duration `yaml:"sync"`
	} `yaml:"cluster"`

	// TrustedProxies may set X-Forwarded-For and the JA4 header. Leave
	// empty when tempeh is the first hop.
	TrustedProxies []string `yaml:"trusted_proxies"`
	JA4Header      string   `yaml:"ja4_header"`

	// GeoIP sets client.country. Header (e.g. CF-IPCountry) is read only
	// from trusted proxies; Database, a MaxMind-format country file, is
	// used when the header is absent. Both are read at startup.
	GeoIP struct {
		Header   string `yaml:"header"`
		Database string `yaml:"database"`
	} `yaml:"geoip"`

	// VerifyCrawlers checks search-engine claims with reverse DNS.
	VerifyCrawlers bool `yaml:"verify_crawlers"`

	Policies []string `yaml:"policies"`
	Sigma    struct {
		Paths []string `yaml:"paths"`
		// CustomDir holds rules uploaded through the admin API. It must be
		// writable (in Docker: inside the /data volume).
		CustomDir string `yaml:"custom_dir"`
		// Sync keeps the SigmaHQ rules current between image updates: one
		// worker downloads them into Dir (shared by the workers), checks
		// that they load and switches over; the others follow. A synced
		// rule replaces the image's copy of it.
		Sync struct {
			// Every: how often (at least 10m); 0 syncs only on
			// `tempeh ctl sigma sync`. Dir must be set either way.
			Every time.Duration `yaml:"every"`
			Dir   string        `yaml:"dir"`
			URL   string        `yaml:"url"`
			// NewRules: "shadow" (default) starts rules that were not
			// loaded before in shadow mode, "rule" uses their status.
			NewRules string `yaml:"new_rules"`
		} `yaml:"sync"`
		sigma.Options `yaml:",inline"`
	} `yaml:"sigma"`

	// WatchRules polls policy and Sigma files (and this config file) at
	// this interval and reloads when they change. 0 disables watching.
	WatchRules time.Duration `yaml:"watch_rules"`

	Thresholds engine.Thresholds `yaml:"thresholds"`
	// Challenge is what a "challenge" decision asks of the client: a
	// browser gets a page that solves a proof of work and then gets a
	// clearance cookie, bound to its address, TLS fingerprint and
	// User-Agent; other requests without one get 403. Taken on reload,
	// except the key.
	Challenge struct {
		// Difficulty: leading zero bits of the SHA-256 the client must find,
		// 2^difficulty hashes on average (16: well under a second).
		Difficulty int `yaml:"difficulty"`
		// TTL is how long a solved challenge counts.
		TTL time.Duration `yaml:"ttl"`
		// KeyFile holds the key that signs challenges and clearances, created
		// on first start. Workers must share it; without one every start
		// makes a new key and earlier clearances end.
		KeyFile string `yaml:"key_file"`
	} `yaml:"challenge"`
	Tarpit struct {
		Delay         time.Duration `yaml:"delay"`
		MaxConcurrent int           `yaml:"max_concurrent"`
		Then          string        `yaml:"then"` // forward (default) or block
	} `yaml:"tarpit"`
	State struct {
		MaxClients      int           `yaml:"max_clients"`
		PenaltyHalfLife time.Duration `yaml:"penalty_half_life"`
		BansFile        string        `yaml:"bans_file"`
		// RuleModesFile persists rule mode overrides set through the API.
		RuleModesFile string `yaml:"rule_modes_file"`
		// BlockPenalty is added to a client's reputation each time one of
		// its requests is blocked, so persistent attackers escalate.
		BlockPenalty float64 `yaml:"block_penalty"`
	} `yaml:"state"`
	Events events.Options `yaml:"events"`

	// Limits protect the upstream from clients that hold connections open
	// and from bodies and responses no application should see. Body and
	// SessionCookies take effect on reload.
	Limits struct {
		// ReadTimeout bounds reading a whole request, body included. Large
		// uploads over slow links need it raised.
		ReadTimeout time.Duration `yaml:"read_timeout"`
		// BufferBody: request bodies up to this size are read completely
		// before the rules run (they see the form fields) and before
		// anything is sent upstream, so a slow sender never ties up an
		// upstream connection. Of larger bodies this much is read first,
		// the rest is streamed.
		BufferBody int64 `yaml:"buffer_body"`
		// Body bounds the shape of request bodies: size, form fields, their
		// nesting, multipart part headers. The whole body is checked as it
		// streams, also without a Content-Length.
		Body body.Limits `yaml:"body"`
		// SessionCookies: a response that sets one of these cookies to
		// anything but a session id (letters, digits, ',' and '-') is
		// withheld. PHP2Shell leaks process memory through PHPSESSID.
		SessionCookies []string `yaml:"session_cookies"`
		// MaxInflightPerClient caps concurrent requests per client (per IP,
		// per /64 for IPv6); excess requests get 429. 0 disables the cap.
		MaxInflightPerClient int `yaml:"max_inflight_per_client"`
	} `yaml:"limits"`

	// Kernel configures the blocklist that `tempeh enforce` applies with
	// nftables, so repeat offenders are dropped before any handshake.
	Kernel struct {
		// EscalatePenalty: a client whose reputation penalty reaches this is
		// added to the kernel blocklist for EscalateTTL (0 disables). Only
		// direct peers are escalated: an address learned from
		// X-Forwarded-For cannot be blocked in the kernel (the packets come
		// from the proxy).
		EscalatePenalty float64       `yaml:"escalate_penalty"`
		EscalateTTL     time.Duration `yaml:"escalate_ttl"`
		MaxEntries      int           `yaml:"max_entries"`
		// IncludeBans also publishes ip and cidr bans to the kernel.
		IncludeBans bool `yaml:"include_bans"`
		// NeverEscalate: addresses that are never escalated, whatever their
		// reputation. Defaults to private, CGNAT and unique-local ranges,
		// where load balancers and proxies live: if one were missing from
		// trusted_proxies, every client would share its address and one
		// attacker could get it dropped in the kernel. Bans still apply.
		NeverEscalate []string `yaml:"never_escalate"`
	} `yaml:"kernel"`

	// Notify sends alerts through Apprise (apprise-api).
	Notify notify.Options `yaml:"notify"`

	Stats struct {
		Retention time.Duration `yaml:"retention"` // per-minute aggregates kept for /v1/stats
		TopK      int           `yaml:"top_k"`     // keys tracked per minute and top-N table
		// PrometheusTop exports the top N clients, rules, paths and JA4
		// fingerprints of the last PrometheusTopWindow as gauges on
		// /metrics (0: off). The values include client IP addresses.
		PrometheusTop       int           `yaml:"prometheus_top"`
		PrometheusTopWindow time.Duration `yaml:"prometheus_top_window"`
		// Hosts with stats of their own (/v1/stats?host=): the listed ones,
		// or without a list the first MaxHosts seen (0 disables). Read at
		// startup.
		Hosts    []string `yaml:"hosts"`
		MaxHosts int      `yaml:"max_hosts"`
	} `yaml:"stats"`

	// Logging configures tempeh's own log on stderr and ships logs and
	// decisions to external systems (syslog, GELF, JSON lines, Loki).
	// Outputs are read at startup; changing them needs a restart.
	Logging struct {
		Level   string           `yaml:"level"`  // stderr: debug, info, warn, error
		Format  string           `yaml:"format"` // stderr: json or text
		Outputs []logship.Output `yaml:"outputs"`
	} `yaml:"logging"`

	// FailOpen lets requests through if evaluation itself fails (a bug or
	// panic). Blocking everything on an internal error is usually worse.
	FailOpen bool `yaml:"fail_open"`

	trusted       []netip.Prefix
	neverEscalate []netip.Prefix
}

// Default returns the built-in defaults; a config file overrides them.
func Default() *Config {
	c := &Config{}
	c.Listen.HTTP = ":8080"
	c.Upstream = "http://127.0.0.1:80"
	c.Admin.Listen = "127.0.0.1:9000"
	c.Policies = []string{"policies"}
	c.Sigma.Options = sigma.DefaultOptions()
	c.Sigma.Sync.URL = sigma.DefaultArchive
	c.Sigma.Sync.NewRules = "shadow"
	c.Thresholds = engine.Thresholds{Tarpit: 50, Block: 80}
	c.Challenge.Difficulty = 16
	c.Challenge.TTL = time.Hour
	c.Tarpit.Delay = 10 * time.Second
	c.Tarpit.MaxConcurrent = 256
	c.State.MaxClients = 200_000
	c.State.PenaltyHalfLife = 10 * time.Minute
	c.State.BlockPenalty = 25
	c.Events = events.Options{Ring: 10000, MaxSizeMB: 100, SampleAllowed: 1,
		Redact:      []string{"authorization", "proxy-authorization", "x-api-key", "x-auth-token"},
		RedactQuery: append([]string(nil), events.DefaultRedactQuery...)}
	c.FailOpen = true
	c.Limits.ReadTimeout = 60 * time.Second
	c.Limits.BufferBody = 64 << 10
	c.Limits.MaxInflightPerClient = 256
	c.Limits.Body = body.DefaultLimits()
	c.Limits.SessionCookies = []string{"PHPSESSID"}
	c.Kernel.EscalatePenalty = 300
	c.Kernel.EscalateTTL = 10 * time.Minute
	c.Kernel.MaxEntries = 100_000
	c.Kernel.IncludeBans = true
	c.Kernel.NeverEscalate = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}
	c.Notify.Events = []string{notify.Escalation, notify.AttackStart, notify.ReloadError, notify.SigmaSync}
	c.Notify.Batch = 30 * time.Second
	c.Notify.Timeout = 10 * time.Second
	c.Notify.AttackBlocksPerMin = 300
	c.VerifyCrawlers = true
	c.Stats.Retention = 24 * time.Hour
	c.Stats.TopK = 32
	c.Stats.PrometheusTopWindow = 15 * time.Minute
	c.Stats.MaxHosts = 16
	c.Cluster.Sync = time.Second
	return c
}

// Load reads a config file (if path is non-empty) on top of the defaults
// and applies environment overrides.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // typos in keys are errors, not silently ignored
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if v := os.Getenv("TEMPEH_UPSTREAM"); v != "" {
		c.Upstream = v
	}
	// For compose files that run the image's config unchanged.
	if v := os.Getenv("TEMPEH_TRUSTED_PROXIES"); v != "" {
		c.TrustedProxies = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if v := os.Getenv("TEMPEH_PROXY_PROTOCOL"); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("TEMPEH_PROXY_PROTOCOL: %w", err)
		}
		c.Listen.ProxyProtocol = on
	}
	if v := os.Getenv("TEMPEH_NODE"); v != "" {
		c.Cluster.Node = v
	}
	if c.Cluster.Node != "" && !events.NodeName.MatchString(c.Cluster.Node) {
		return nil, fmt.Errorf("cluster.node %q: use up to 32 lowercase letters, digits, - and _, starting with a letter", c.Cluster.Node)
	}
	if c.Cluster.Sync <= 0 {
		return nil, errors.New("cluster.sync must be > 0")
	}
	c.Events.Node = c.Cluster.Node
	if v := os.Getenv("TEMPEH_ADMIN_TOKEN"); v != "" {
		c.Admin.Token = v
	}
	if v := os.Getenv("TEMPEH_READ_TOKEN"); v != "" {
		c.Admin.ReadToken = v
	}
	// Notification settings from the environment keep service credentials
	// (Apprise URLs contain tokens) out of the config file.
	if v := os.Getenv("TEMPEH_APPRISE_URL"); v != "" {
		c.Notify.AppriseURL = v
	}
	if v := os.Getenv("TEMPEH_APPRISE_URLS"); v != "" {
		c.Notify.URLs = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	}
	for _, e := range c.Notify.Events {
		switch e {
		case notify.Escalation, notify.AttackStart, notify.Ban, notify.ReloadError, notify.SigmaSync:
		default:
			return nil, fmt.Errorf("notify.events: unknown event %q (escalation, attack, ban, reload_error, sigma_sync)", e)
		}
	}
	if _, err := logship.ParseLevel(c.Logging.Level); err != nil {
		return nil, fmt.Errorf("logging.level: %w", err)
	}
	if c.Logging.Format != "" && c.Logging.Format != "json" && c.Logging.Format != "text" {
		return nil, fmt.Errorf("logging.format must be json or text, got %q", c.Logging.Format)
	}
	if err := logship.Prepare(c.Logging.Outputs); err != nil {
		return nil, err
	}
	var err error
	if c.trusted, err = parsePrefixes("trusted_proxies", c.TrustedProxies); err != nil {
		return nil, err
	}
	if c.neverEscalate, err = parsePrefixes("kernel.never_escalate", c.Kernel.NeverEscalate); err != nil {
		return nil, err
	}
	if c.Tarpit.Then != "" && c.Tarpit.Then != "forward" && c.Tarpit.Then != "block" {
		return nil, fmt.Errorf("tarpit.then must be forward or block, got %q", c.Tarpit.Then)
	}
	if c.Thresholds.Block <= 0 {
		return nil, errors.New("thresholds.block must be > 0")
	}
	if th := c.Thresholds; th.Challenge < 0 || th.Challenge > 0 &&
		(th.Challenge >= th.Block || th.Tarpit > 0 && th.Challenge >= th.Tarpit) {
		return nil, errors.New("thresholds.challenge must be below thresholds.tarpit (unless that is 0) and thresholds.block")
	}
	if d := c.Challenge.Difficulty; d < 1 || d > 28 {
		return nil, fmt.Errorf("challenge.difficulty must be 1 to 28 (leading zero bits), got %d", d)
	}
	if c.Challenge.TTL < time.Minute {
		return nil, errors.New("challenge.ttl must be at least 1m")
	}
	if s := c.Sigma.Sync; s.Every != 0 && (s.Every < 10*time.Minute || s.Dir == "") {
		return nil, errors.New("sigma.sync.every must be at least 10m, with sigma.sync.dir set")
	}
	if n := c.Sigma.Sync.NewRules; n != "shadow" && n != "rule" {
		return nil, fmt.Errorf("sigma.sync.new_rules must be shadow or rule, got %q", n)
	}
	if err := c.Limits.Body.Prepare(); err != nil {
		return nil, fmt.Errorf("limits.body: %w", err)
	}
	return c, nil
}

// parsePrefixes accepts CIDRs and single addresses.
func parsePrefixes(field string, list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("%s: %q: %w", field, s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// MayEscalate reports whether a client address may be escalated to the
// kernel blocklist.
func (c *Config) MayEscalate(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.neverEscalate {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Trusted reports whether a direct peer may set forwarding headers.
func (c *Config) Trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Diagnostics lists problems found while loading rules.
type Diagnostics struct {
	PolicyErrors []error
	Sigma        *sigma.Report
	Policies     int
}

// OK reports whether every rule loaded.
func (d *Diagnostics) OK() bool {
	return len(d.PolicyErrors) == 0 && len(d.Sigma.Failed) == 0
}

// SigmaPaths returns every Sigma rule path: the custom rule directory and
// the synced SigmaHQ rules, if they exist, and the configured paths.
func (c *Config) SigmaPaths() []string {
	var paths []string
	for _, l := range c.sigmaLayers() {
		paths = append(paths, l...)
	}
	return paths
}

// sigmaLayers groups the Sigma paths by priority: a rule in an earlier
// group replaces the rule with the same id in a later one.
func (c *Config) sigmaLayers() [][]string {
	var layers [][]string
	if c.Sigma.CustomDir != "" {
		if _, err := os.Stat(c.Sigma.CustomDir); err == nil {
			layers = append(layers, []string{c.Sigma.CustomDir})
		}
	}
	if d := c.SyncedSigma(); d != "" {
		layers = append(layers, []string{d})
	}
	return append(layers, c.Sigma.Paths)
}

// SyncedSigmaPointer is the file in sigma.sync.dir that names the current
// rule set.
const SyncedSigmaPointer = "current"

// SyncedSigma returns the directory of the current synced SigmaHQ rule set,
// or "" before the first sync.
func (c *Config) SyncedSigma() string {
	dir := c.Sigma.Sync.Dir
	if dir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(dir, SyncedSigmaPointer))
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(data))
	if v == "" || v != filepath.Base(v) || strings.HasPrefix(v, ".") {
		return ""
	}
	if st, err := os.Stat(filepath.Join(dir, v)); err != nil || !st.IsDir() {
		return ""
	}
	return filepath.Join(dir, v)
}

// BuildRules compiles policies and Sigma rules into a rule set. modes
// overrides the mode of individual rules by id (nil for none).
func (c *Config) BuildRules(modes map[string]engine.Mode) (*engine.RuleSet, *Diagnostics) {
	d := &Diagnostics{}
	rules, errs := policy.LoadPaths(c.Policies)
	d.PolicyErrors = errs
	d.Policies = len(rules)

	d.Sigma = &sigma.Report{}
	for _, layer := range c.sigmaLayers() {
		files, ferrs := policy.Expand(layer)
		rep := sigma.Load(files, c.Sigma.Options)
		for _, e := range ferrs {
			rep.Failed = append(rep.Failed, sigma.Issue{Reason: e.Error()})
		}
		d.Sigma.Merge(rep)
	}
	rules = append(rules, d.Sigma.Loaded...)
	for _, r := range rules {
		if m, ok := modes[r.Meta().ID]; ok {
			r.Meta().Mode = m
		}
	}
	return engine.NewRuleSet(rules, c.Thresholds), d
}

// WatchedFiles lists every file whose change should trigger a reload.
func (c *Config) WatchedFiles(configPath string) []string {
	files, _ := policy.Expand(append(slices.Clone(c.Policies), c.SigmaPaths()...))
	if configPath != "" {
		files = append(files, configPath)
	}
	if c.Sigma.Sync.Dir != "" {
		files = append(files, filepath.Join(c.Sigma.Sync.Dir, SyncedSigmaPointer))
	}
	return files
}

// Signature summarizes names, sizes and modification times of files, so a
// poller can detect changes cheaply.
func Signature(files []string) string {
	h := fnv.New64a()
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			fmt.Fprintf(h, "%s|missing\n", f)
			continue
		}
		fmt.Fprintf(h, "%s|%d|%d\n", f, st.Size(), st.ModTime().UnixNano())
	}
	return fmt.Sprintf("%x", h.Sum64())
}
