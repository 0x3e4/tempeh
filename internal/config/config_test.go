package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignatureDetectsChanges(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	cfg.Policies = []string{dir}
	cfg.Sigma.Paths = nil
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", "rules: []")
	s1 := Signature(cfg.WatchedFiles(""))
	if s1 != Signature(cfg.WatchedFiles("")) {
		t.Fatal("signature not stable")
	}
	write("b.yaml", "rules: []") // new file
	s2 := Signature(cfg.WatchedFiles(""))
	if s2 == s1 {
		t.Fatal("new file not detected")
	}
	later := time.Now().Add(time.Second)
	os.Chtimes(filepath.Join(dir, "a.yaml"), later, later) // edited in place
	if Signature(cfg.WatchedFiles("")) == s2 {
		t.Fatal("modification not detected")
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("thresholds: {blok: 10}\n"), 0o644)
	if _, err := Load(f); err == nil {
		t.Fatal("typo in config key accepted")
	}
}

// A greynoise section of before GreyNoise became one of the lookups is
// refused with where it went, not as an unknown key; lookups.greynoise
// loads.
func TestOldGreyNoiseSection(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.yaml")
	os.WriteFile(old, []byte("greynoise:\n  enabled: true\n  daily_limit: 50\n"), 0o644)
	if _, err := Load(old); err == nil || !strings.Contains(err.Error(), "lookups.greynoise") || !strings.Contains(err.Error(), "client.lookups.greynoise") {
		t.Fatalf("the old section: %v", err)
	}
	empty := filepath.Join(dir, "empty.yaml")
	os.WriteFile(empty, []byte("greynoise: {}\n"), 0o644)
	if _, err := Load(empty); err == nil {
		t.Fatal("an empty old section was taken")
	}
	moved := filepath.Join(dir, "moved.yaml")
	os.WriteFile(moved, []byte("lookups:\n  greynoise: {enabled: true, daily_limit: 50}\n"), 0o644)
	cfg, err := Load(moved)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Lookups["greynoise"]; !l.Enabled || l.DailyLimit == nil || *l.DailyLimit != 50 {
		t.Fatalf("lookups.greynoise: %+v", l)
	}
}

func TestChallengeConfig(t *testing.T) {
	cases := map[string]bool{
		"thresholds: {challenge: 30}":                       true,
		"thresholds: {challenge: 60}":                       false, // not below tarpit
		"thresholds: {challenge: 60, tarpit: 0}":            true,
		"thresholds: {challenge: 90, tarpit: 0}":            false, // not below block
		"challenge: {difficulty: 0}":                        false,
		"challenge: {difficulty: 29}":                       false,
		"challenge: {ttl: 30s}":                             false,
		"challenge: {difficulty: 20, ttl: 2h, key_file: k}": true,
	}
	for yaml, ok := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		if _, err := Load(f); (err == nil) != ok {
			t.Errorf("%q: err = %v", yaml, err)
		}
	}
}

func TestNetworkPrefixConfig(t *testing.T) {
	cases := map[string]int{ // what network_prefix_v4 becomes; -1: refused
		"":                                 24,
		"swarms: {network_prefix_v4: 0}":   0,
		"swarms: {network_prefix_v4: 16}":  16,
		"swarms: {network_prefix_v4: 31}":  31,
		"swarms: {network_prefix_v4: 15}":  -1,
		"swarms: {network_prefix_v4: 32}":  -1,
		"swarms: {network_prefix_v4: -24}": -1,
	}
	for yaml, want := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml+"\n"), 0o644)
		c, err := Load(f)
		switch {
		case want < 0 && err == nil:
			t.Errorf("%q accepted", yaml)
		case want >= 0 && err != nil:
			t.Errorf("%q: %v", yaml, err)
		case want >= 0 && c.Swarms.NetworkPrefixV4 != want:
			t.Errorf("%q: %d", yaml, c.Swarms.NetworkPrefixV4)
		}
	}
}

func TestLoginLongWindowConfig(t *testing.T) {
	cases := map[string]time.Duration{ // what long_window becomes; -1: refused
		"":                           24 * time.Hour,
		"login: {long_window: 0s}":   0,
		"login: {long_window: 6h}":   6 * time.Hour,
		"login: {long_window: 168h}": 168 * time.Hour,
		"login: {long_window: 169h}": -1,
		"login: {long_window: -1h}":  -1,
	}
	for yaml, want := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml+"\n"), 0o644)
		c, err := Load(f)
		switch {
		case want < 0 && err == nil:
			t.Errorf("%q accepted", yaml)
		case want >= 0 && err != nil:
			t.Errorf("%q: %v", yaml, err)
		case want >= 0 && c.Login.LongWindow != want:
			t.Errorf("%q: %v", yaml, c.Login.LongWindow)
		}
	}
}

func TestLoginSessionsConfig(t *testing.T) {
	cases := map[string]bool{ // accepted
		"":                               true,
		"login: {sessions: {ttl: 1h}}":   true,
		"login: {sessions: {ttl: 30s}}":  false,
		"login: {sessions: {ttl: 169h}}": false,
		"login: {sessions: {enabled: false, ttl: 0s}}":           true,
		"login: {sessions: {paths: [{path: /oauth2/callback}]}}": true,
		"login: {sessions: {paths: [{path: oauth2}]}}":           false,
	}
	for yaml, ok := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml+"\n"), 0o644)
		c, err := Load(f)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v", yaml, err)
		}
		if err == nil && yaml == "" && (!c.Login.Sessions.Enabled || c.Login.Sessions.TTL != 24*time.Hour || c.LoginWatched()) {
			t.Errorf("defaults: %+v", c.Login.Sessions)
		}
	}
	// A callback path alone is a reason to watch, and its method is GET.
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("login: {sessions: {paths: [{path: /cb}]}}\n"), 0o644)
	if c, err := Load(f); err != nil || !c.LoginWatched() || c.Login.Sessions.Paths[0].Method != "GET" {
		t.Errorf("%v %+v", err, c)
	}
}

// A range may be escalated only if none of it is never escalated: an IPv6
// client goes to the kernel with its /64, which must not take hosts of a
// smaller never_escalate range along.
func TestMayEscalateRange(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("kernel: {never_escalate: [\"2001:db8:0:1::/112\", 10.0.0.0/8]}\n"), 0o644)
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{
		"2001:db8:0:1::/64": false, // holds the /112
		"2001:db8:0:2::/64": true,
		"10.1.2.3/32":       false,
		"192.0.2.1/32":      true,
	} {
		if got := c.MayEscalateRange(netip.MustParsePrefix(p)); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	if !c.MayEscalate(netip.MustParseAddr("2001:db8:0:1::ab:cd")) {
		t.Error("the address itself is outside the /112")
	}
}

func TestMayEscalate(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"203.0.113.9": true, "2001:db8::1": true,
		"10.1.2.3": false, "172.20.0.1": false, "192.168.0.9": false, "100.100.1.1": false, "fd12::1": false,
		"::ffff:10.0.0.1": false, // IPv4-mapped private address
	} {
		if got := c.MayEscalate(netip.MustParseAddr(addr)); got != want {
			t.Errorf("MayEscalate(%s) = %v, want %v", addr, got, want)
		}
	}
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("kernel: {never_escalate: [nope]}\n"), 0o644)
	if _, err := Load(f); err == nil {
		t.Error("invalid never_escalate accepted")
	}
}

func TestLoggingConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(body string) error {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := Load(p)
		return err
	}
	if err := load("logging:\n  level: debug\n  format: text\n  outputs:\n    - {type: syslog, url: \"udp://syslog:514\"}\n    - {type: gelf, url: \"tcp://graylog:12201\", streams: [events], events: blocked}\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"logging: {level: loud}",
		"logging: {format: xml}",
		"logging: {outputs: [{type: syslog, url: \"http://x\"}]}",
		"logging: {outputs: [{type: json, url: \"tcp://x:1\", typo: 1}]}",
	} {
		if err := load(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// A Tor circuit never sets forwarding headers or goes to the kernel, even
// when a range of trusted_proxies or a customised never_escalate would let
// it; listen.onion needs a port of its own.
func TestOnionConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(body string) (*Config, error) {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(p)
	}
	c, err := load("trusted_proxies: [\"fc00::/7\"]\nkernel: {never_escalate: []}\nlisten: {onion: \"127.0.0.1:8090\"}\n")
	if err != nil {
		t.Fatal(err)
	}
	circuit := netip.MustParseAddr("fc00:dead:beef:4dad::1:6")
	if c.Trusted(circuit) || c.MayEscalate(circuit) {
		t.Errorf("circuit: trusted %v, may escalate %v", c.Trusted(circuit), c.MayEscalate(circuit))
	}
	if other := netip.MustParseAddr("fc00::5"); !c.Trusted(other) {
		t.Error("the rest of fc00::/7 is no longer trusted")
	}
	for _, bad := range []string{"listen: {onion: nope}", "listen: {onion: \"127.0.0.1\"}", "listen: {http: \":8080\", onion: \":8080\"}"} {
		if _, err := load(bad + "\n"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
