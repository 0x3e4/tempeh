package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadRoutes(t *testing.T, body string) (*Config, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(f)
}

// A host takes one route or a list; paths, methods and names are
// normalized, a route naming a backend is named after it by default.
func TestRouteLists(t *testing.T) {
	c, err := loadRoutes(t, `backends:
  api: {upstream: [http://a:8080, {url: http://b:8080, weight: 2}], health: {path: /healthz}}
routes:
  Shop.Example.com:
    - {path: /api/, methods: [get, post], backend: api}
    - {name: beta, when: 'client.country == "AT"', upstream: http://beta:3000}
    - {upstream: http://web:3000}
  docs.example.com: {upstream: http://docs}
`)
	if err != nil {
		t.Fatal(err)
	}
	l := c.Routes["shop.example.com"]
	if len(l) != 3 || l[0].Path != "/api" || l[0].Methods[1] != "POST" || l[0].Name != "api" || l[1].Name != "beta" || l[2].Conditional() {
		t.Errorf("routes: %+v", l)
	}
	if len(c.Routes["docs.example.com"]) != 1 || c.Backends["api"].Health.Interval == 0 || c.Backends["api"].TLSVerify != TLSVerifyFull {
		t.Errorf("single route or backend defaults: %+v %+v", c.Routes["docs.example.com"], c.Backends["api"])
	}
}

func TestRouteListsRefused(t *testing.T) {
	for _, c := range []struct{ yaml, want string }{
		{`routes: {a.example.com: [{backend: nope}]}`, "not in backends"},
		{"backends: {api: {upstream: http://a}}\nroutes: {a.example.com: [{backend: api, upstream: http://b}]}", "not both"},
		{"backends: {api: {upstream: http://a}}\nroutes: {a.example.com: [{backend: api, tls_verify: off}]}", "not both"},
		{`routes: {a.example.com: [{path: api, upstream: http://a}]}`, "must start with /"},
		{`routes: {a.example.com: [{path: /a/../b, upstream: http://a}]}`, "dot segment"},
		{`routes: {a.example.com: [{path: "/a%2fb", upstream: http://a}]}`, "plain path"},
		{`routes: {a.example.com: [{path: //a, upstream: http://a}]}`, "empty segment"},
		{`routes: {a.example.com: [{strip_prefix: true, upstream: http://a}]}`, "strip_prefix"},
		{`routes: {a.example.com: [{path: /, strip_prefix: true, upstream: http://a}]}`, "strip_prefix"},
		{`routes: {a.example.com: [{methods: ["GET /"], upstream: http://a}]}`, "no HTTP method"},
		{`routes: {a.example.com: [{name: Bad Name, upstream: http://a}]}`, "name"},
		{`routes: {a.example.com: [{when: client.penalty > 10, upstream: http://a}]}`, "cannot read client.penalty"},
		{`routes: {a.example.com: [{when: 'body.type == "json"', upstream: http://a}]}`, "undeclared reference"},
		{`routes: {a.example.com: [{when: size(req) > 3, upstream: http://a}]}`, "by name"},
		{`routes: {a.example.com: [{pth: /api, upstream: http://a}]}`, "pth"},
		{`routes: {a.example.com: []}`, "1 to 100"},
		{`backends: {"Bad": {upstream: http://a}}`, "backends"},
		{"backends: {api: {upstream: http://a}}\nroutes: {a.example.com: [{backend: api, timeout: {connect: 1s}}]}", "connect belongs"},
		{`routes: {a.example.com: [{upstream: http://a, timeout: {response: 500ms}}]}`, "response must be"},
		{`backends: {api: {upstream: http://a, timeout: {idle: 48h}}}`, "idle must be"},
		{`upstream_timeout: {read: 1m}`, "limits.read_timeout"},
		{`upstream_timeout: {connect: 10m}`, "connect must be"},
		{`backends: {api: {}}`, "upstream"},
	} {
		if _, err := loadRoutes(t, c.yaml+"\n"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.yaml, err, c.want)
		}
	}
	var many strings.Builder
	many.WriteString("routes:\n  a.example.com:\n")
	for range MaxRoutesPerHost + 1 {
		many.WriteString("    - {upstream: http://a}\n")
	}
	if _, err := loadRoutes(t, many.String()); err == nil {
		t.Error("more than MaxRoutesPerHost routes accepted")
	}
}

func TestTimeouts(t *testing.T) {
	c, err := loadRoutes(t, `upstream_timeout: {connect: 5s, response: 2m, idle: 1h}
backends:
  app: {upstream: http://a, timeout: {connect: 2s, response: 30s}}
routes:
  shop.example.com:
    - {path: /reports, backend: app, timeout: {response: 10m, read: 30m}}
    - {upstream: http://b, timeout: {connect: 1s, idle: 5m}}
`)
	if err != nil {
		t.Fatal(err)
	}
	l := c.Routes["shop.example.com"]
	if c.UpstreamTimeout.Response.String() != "2m0s" || c.Backends["app"].Timeout.Connect.String() != "2s" ||
		l[0].Timeout.Read.String() != "30m0s" || l[1].Timeout.Connect.String() != "1s" {
		t.Errorf("timeouts: %+v %+v %+v", c.UpstreamTimeout, c.Backends["app"].Timeout, l)
	}
}

func TestTimeoutsString(t *testing.T) {
	tm := Timeouts{Connect: 500 * time.Millisecond, Response: 10 * time.Minute, Read: time.Hour, Idle: 90 * time.Minute}
	if got := tm.String(); got != "connect 500ms, response 10m, read 1h, idle 1h30m" {
		t.Errorf("%q", got)
	}
	if (Timeouts{}).String() != "" {
		t.Error("no timeouts named some")
	}
}

func TestBalanceConfig(t *testing.T) {
	c, err := loadRoutes(t, `upstream_balance: {method: least_conn, slow_start: 30s}
backends:
  app: {upstream: [http://a, http://b], balance: {sticky: cookie, cookie: app_srv}}
routes:
  x.example.com: {upstream: [http://c, http://d], balance: {sticky: client}}
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.UpstreamBalance.String() != "least_conn, slow start 30s" || c.Backends["app"].Balance.Cookie != "app_srv" ||
		c.Routes["x.example.com"][0].Balance.Sticky != StickyClient {
		t.Errorf("%+v %+v %+v", c.UpstreamBalance, c.Backends["app"].Balance, c.Routes["x.example.com"])
	}
	for _, bad := range []struct{ yaml, want string }{
		{`upstream_balance: {method: random}`, "method"},
		{`upstream_balance: {slow_start: 500ms}`, "slow_start"},
		{`upstream_balance: {sticky: ip}`, "sticky"},
		{`upstream_balance: {cookie: x}`, "sticky: cookie"},
		{`upstream_balance: {sticky: cookie, cookie: "a b"}`, "cookie name"},
		{"backends: {app: {upstream: http://a}}\nroutes: {x.example.com: [{backend: app, balance: {sticky: client}}]}", "belong to the backend"},
	} {
		if _, err := loadRoutes(t, bad.yaml+"\n"); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v, want %q", bad.yaml, err, bad.want)
		}
	}
}

// guarded belongs to the backend a route names; a send Host is a name;
// upstream_allow takes addresses with ports, addresses and networks, no
// names; a sticky cookie is not one of tempeh's own.
func TestGuardedAndAllow(t *testing.T) {
	c, err := loadRoutes(t, "upstream_allow: [\"127.0.0.1:3000\", \"10.0.0.0/8\", \"::1\"]\n"+
		"backends:\n  app: {upstream: http://a, guarded: true}\n"+
		"routes:\n  x.example.com: {upstream: http://b, guarded: true, host: upstream}\n  y.example.com: {backend: app}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Backends["app"].Guarded || !c.Routes["x.example.com"][0].Guarded {
		t.Error("guarded not read")
	}
	a := c.UpstreamAllowed()
	for ap, want := range map[string]bool{"127.0.0.1:3000": true, "127.0.0.1:3001": false, "10.1.2.3:80": true, "[::1]:9": true, "[::2]:9": false} {
		if got := a.Allows(netip.MustParseAddrPort(ap)); got != want {
			t.Errorf("allows %s: %v", ap, got)
		}
	}
	for _, bad := range []struct{ yaml, want string }{
		{"backends: {app: {upstream: http://a}}\nroutes: {x.example.com: {backend: app, guarded: true}}", "belong to the backend"},
		{"backends: {app: {upstream: http://a}}\nroutes: {x.example.com: {backend: app, health: {interval: 5s}}}", "belong to the backend"},
		{"routes: {x.example.com: {upstream: http://a, host: \"a/b\"}}", "host"},
		{"routes: {x.example.com: {upstream: http://a, host: \"a b\"}}", "host"},
		{"upstream_allow: [app.internal:3000]", "upstream_allow"},
		{"routes: {x.example.com: {upstream: http://a, balance: {sticky: cookie, cookie: tempeh_visit}}}", "tempeh's own cookie"},
	} {
		if _, err := loadRoutes(t, bad.yaml+"\n"); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v, want %q", bad.yaml, err, bad.want)
		}
	}
}

// A network of everything in upstream_allow is refused.
func TestAllowEverythingRefused(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "::/0"} {
		if _, err := loadRoutes(t, "upstream_allow: [\""+s+"\"]\n"); err == nil {
			t.Errorf("%s taken", s)
		}
	}
}
