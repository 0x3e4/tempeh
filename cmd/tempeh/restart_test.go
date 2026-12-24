package main

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/login"
	"github.com/0x3e4/tempeh/internal/logship"
)

// A reload says what it cannot take up, instead of saying nothing.
func TestRestartOnly(t *testing.T) {
	old, fresh := &config.Config{}, &config.Config{}
	if got := restartOnly(old, fresh); len(got) != 0 {
		t.Fatalf("nothing changed: %v", got)
	}
	fresh.Logging.Outputs = []logship.Output{{Name: "graylog", Type: "gelf", URL: "tcp://logs.example.net:12201"}}
	fresh.Admin.Listen = ":9000"
	fresh.Routes = map[string]config.RouteList{"shop.example.com": nil}               // a reload takes routes up
	fresh.Feeds.Lists = []feed.Source{{Name: "tor"}}                                  // and the address lists
	fresh.Notify.AppriseURL = "http://apprise.example.com"                            // and the notifications
	fresh.Thresholds.Hosts = map[string]engine.HostThresholds{"shop.example.com": {}} // and thresholds, the hosts' too
	if got := restartOnly(old, fresh); !slices.Equal(got, []string{"admin.listen", "logging.outputs"}) {
		t.Fatalf("%v", got)
	}
}

// Regression: settings the edge, the admin API, the trackers and the
// notifier take at the start are named when a reload changes them, so a
// withdrawn proxy, an added redaction, login endpoint or blocklist feed is
// not believed to be in effect.
func TestRestartOnlyStartupSettings(t *testing.T) {
	cases := map[string]func(c *config.Config){
		"trusted_proxies":                func(c *config.Config) { c.TrustedProxies = []string{"10.9.9.9"} },
		"ja4_header":                     func(c *config.Config) { c.JA4Header = "X-JA4" },
		"geoip.header":                   func(c *config.Config) { c.GeoIP.Header = "CF-IPCountry" },
		"auth.enabled":                   func(c *config.Config) { c.Auth.Enabled = true },
		"admin.metrics_auth":             func(c *config.Config) { c.Admin.MetricsAuth = true },
		"stats.prometheus_top":           func(c *config.Config) { c.Stats.PrometheusTop = 10 },
		"events.redact_headers":          func(c *config.Config) { c.Events.Redact = []string{"x-assertion"} },
		"kernel.never_escalate":          func(c *config.Config) { c.Kernel.NeverEscalate = []string{"192.168.0.0/16"} },
		"fail_open":                      func(c *config.Config) { c.FailOpen = true },
		"state.block_penalty":            func(c *config.Config) { c.State.BlockPenalty = 50 },
		"verify_crawlers":                func(c *config.Config) { c.VerifyCrawlers = true },
		"upstream":                       func(c *config.Config) { c.Upstream = config.Upstreams{{URL: "http://app:8080"}} },
		"upstream_tls_verify":            func(c *config.Config) { c.UpstreamTLSVerify = "off" },
		"limits.buffer_body":             func(c *config.Config) { c.Limits.BufferBody = 1 },
		"limits.max_inflight_per_client": func(c *config.Config) { c.Limits.MaxInflightPerClient = 1 },
		"login.endpoints":                func(c *config.Config) { c.Login.Endpoints = make([]login.Endpoint, 1) },
		"login.window":                   func(c *config.Config) { c.Login.Window = time.Minute },
		"feeds.every":                    func(c *config.Config) { c.Feeds.Every = time.Minute },
		"swarms.enabled":                 func(c *config.Config) { c.Swarms.Enabled = true },
		"state.penalty_half_life":        func(c *config.Config) { c.State.PenaltyHalfLife = time.Minute },
		"state.max_clients":              func(c *config.Config) { c.State.MaxClients = 1 },
		"costs.learn":                    func(c *config.Config) { c.Costs.Learn = true },
		"upstream_timeout.response":      func(c *config.Config) { c.UpstreamTimeout.Response = time.Second },
		"upstream_balance.method":        func(c *config.Config) { c.UpstreamBalance.Method = config.BalanceLeastConn },
		"admin.token_file":               func(c *config.Config) { c.Admin.Token = "secret" },
		"dashboard.mcp.listen":           func(c *config.Config) { c.Dashboard.MCP.Listen = ":9300" },
	}
	for want, change := range cases {
		fresh := &config.Config{}
		change(fresh)
		if got := restartOnly(&config.Config{}, fresh); !slices.Contains(got, want) {
			t.Errorf("%s: a reload changing it names %v", want, got)
		}
	}
}

// Every setting of config.Config, changed on its own, is either taken up
// by a reload (and named nowhere) or named in the restart list: a setting
// added later counts as needing a restart until reloaded says otherwise.
func TestRestartOnlyEverySetting(t *testing.T) {
	var paths []string
	walkSettings(reflect.ValueOf(&config.Config{}).Elem(), reflect.ValueOf(&config.Config{}).Elem(), "",
		func(path string, _, _ reflect.Value) { paths = append(paths, path) })
	if len(paths) < 100 {
		t.Fatalf("only %d settings found", len(paths))
	}
	restart := 0
	for k, path := range paths {
		old, fresh := &config.Config{}, &config.Config{}
		i := 0
		walkSettings(reflect.ValueOf(old).Elem(), reflect.ValueOf(fresh).Elem(), "", func(_ string, _, b reflect.Value) {
			if i == k {
				setSomething(t, path, b)
			}
			i++
		})
		got := restartOnly(old, fresh)
		switch {
		case takenUp(path) && len(got) != 0:
			t.Errorf("%s: a reload takes it up, yet the restart list says %v", path, got)
		case !takenUp(path) && len(got) == 0:
			t.Errorf("%s: a reload does not take it up, yet the restart list is empty", path)
		case !takenUp(path):
			restart++
		}
	}
	t.Logf("%d settings, %d of them need a restart", len(paths), restart)
}

// setSomething gives a setting a value other than its zero one.
func setSomething(t *testing.T, path string, v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		m.SetMapIndex(reflect.Zero(v.Type().Key()), reflect.Zero(v.Type().Elem()))
		v.Set(m)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Unix(1, 0)))
			return
		}
		t.Fatalf("%s: a struct setting walked whole (%s)", path, v.Type())
	default:
		t.Fatalf("%s: no value for a %s", path, v.Kind())
	}
}

// Regression: what the login tracker keeps for an endpoint with a limit on
// logins at once looked like a setting that changed, on every reload.
func TestRestartOnlyRunningTracker(t *testing.T) {
	running, fresh := &config.Config{}, &config.Config{}
	for _, c := range []*config.Config{running, fresh} {
		c.Login.Endpoints = []login.Endpoint{{Path: "/login", Concurrency: 4}}
	}
	login.New(running.Login.Endpoints, time.Minute, nil)
	if got := restartOnly(running, fresh); len(got) != 0 {
		t.Fatalf("nothing changed: %v", got)
	}
}
