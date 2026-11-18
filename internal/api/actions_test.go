package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/state"
)

const dashHost = "tempeh.example.com"

// actionClient asks the dashboard as a page of it would.
type actionClient struct {
	t   *testing.T
	url string
}

func (c actionClient) do(method, path, body string, edit func(*http.Request)) (int, string) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.url+path, strings.NewReader(body))
	req.Host = dashHost
	req.Header.Set("Origin", "https://"+dashHost)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(actionHeader, "1")
	req.Header.Set("X-authentik-username", "bob") // the proxy names who acts
	if edit != nil {
		edit(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func dashboardActions(t *testing.T, e *env) actionClient {
	t.Helper()
	cfg := e.a.Config()
	cfg.Dashboard.Hosts = []string{dashHost}
	cfg.Dashboard.Actions = true
	cfg.Dashboard.UserHeader = "X-authentik-username"
	srv := httptest.NewServer(e.a.DashboardHandler())
	t.Cleanup(srv.Close)
	return actionClient{t, srv.URL}
}

// A change needs dashboard.actions, and a page of the dashboard asking.
func TestDashboardActionGuards(t *testing.T) {
	e := setup(t)
	c := dashboardActions(t, e)
	ban := `{"kind":"ip","value":"203.0.113.9","ttl":"1h"}`
	banned := func() int { return len(e.a.Edge.Bans.List()) }

	for name, edit := range map[string]func(*http.Request){
		"another site's form": func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		},
		"a sibling site":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"another origin":       func(r *http.Request) { r.Header.Set("Origin", "https://evil.example"); r.Header.Del("Sec-Fetch-Site") },
		"no origin":            func(r *http.Request) { r.Header.Del("Origin"); r.Header.Del("Sec-Fetch-Site") },
		"an empty origin":      func(r *http.Request) { r.Header.Set("Origin", "null") },
		"without the header":   func(r *http.Request) { r.Header.Del(actionHeader) },
		"with an empty header": func(r *http.Request) { r.Header.Set(actionHeader, "") },
	} {
		if code, body := c.do("POST", "/api/bans", ban, edit); code != 403 || banned() != 0 {
			t.Errorf("%s: %d %s, %d bans", name, code, body, banned())
		}
	}
	if code, body := c.do("POST", "/api/bans", ban, nil); code != 201 || banned() != 1 {
		t.Fatalf("from the page: %d %s", code, body)
	}
	// Behind a proxy that renames Host (to the name it forwards, which is in
	// dashboard.hosts), the page's Origin is the public name. The browser's
	// Sec-Fetch-Site says it is the page's own; without it, a public name
	// Origin is not enough.
	// A script may still send the old name.
	legacy := func(r *http.Request) { r.Header.Del(actionHeader); r.Header.Set(legacyActionHeader, "1") }
	if code, body := c.do("POST", "/api/reload", "", legacy); code != 200 {
		t.Fatalf("with X-Tempeh-Action: %d %s", code, body)
	}
	public := func(r *http.Request) { r.Header.Set("Origin", "https://tempeh.public.example") }
	if code, body := c.do("POST", "/api/reload", "", public); code != 200 {
		t.Fatalf("behind a proxy that renames Host: %d %s", code, body)
	}
	code, body2 := c.do("POST", "/api/reload", "", func(r *http.Request) { public(r); r.Header.Del("Sec-Fetch-Site") })
	if code != 403 || !strings.Contains(body2, "tempeh.public.example") || !strings.Contains(body2, dashHost) {
		t.Fatalf("no fetch metadata, another name: %d %s", code, body2)
	}

	// The page itself still only reads without the switch.
	e.a.Config().Dashboard.Actions = false
	if code, _ := c.do("POST", "/api/bans", `{"kind":"ip","value":"203.0.113.10"}`, nil); code != 403 || banned() != 1 {
		t.Errorf("with actions off: %d", code)
	}
	_, body := c.do("GET", "/api/actions", "", nil)
	if !strings.Contains(body, `"enabled": false`) {
		t.Errorf("actions: %s", body)
	}
	// And a switch without a list of hosts is no switch: rebinding a name to
	// the dashboard would make any page a page of the dashboard.
	e.a.Config().Dashboard.Actions = true
	e.a.Config().Dashboard.Hosts = nil
	// (The name it is opened under is refused outright: 421.)
	if code, _ := c.do("POST", "/api/bans", `{"kind":"ip","value":"203.0.113.11"}`, nil); code != 403 && code != 421 || banned() != 1 {
		t.Errorf("without hosts: %d", code)
	}
}

func TestDashboardBypass(t *testing.T) {
	e := setup(t)
	var err error
	if e.a.Edge.Bypass, err = state.NewBypasses(""); err != nil {
		t.Fatal(err)
	}
	c := dashboardActions(t, e)
	alice := func(r *http.Request) { r.Header.Set("X-authentik-username", "alice") }

	for body, want := range map[string]int{
		`{"host":"all","ttl":"30s"}`:       400, // too short to mean it
		`{"host":"all","ttl":"25h"}`:       400, // nobody forgets one for that long
		`{"host":"all"}`:                   400,
		`{"host":"not a host","ttl":"1h"}`: 400,
	} {
		if code, b := c.do("POST", "/api/bypass", body, alice); code != want {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}
	code, body := c.do("POST", "/api/bypass", `{"host":"SHOP.example:443","ttl":"1h","reason":"checking a report"}`, alice)
	var b state.Bypass
	json.Unmarshal([]byte(body), &b)
	if code != 201 || b.Host != "shop.example" || b.By != "alice" || time.Until(b.Until) > time.Hour {
		t.Fatalf("%d %s", code, body)
	}
	if _, ok := e.a.Edge.Bypass.Active("shop.example"); !ok {
		t.Error("not in effect")
	}
	_, body = c.do("GET", "/api/bypass", "", nil)
	if !strings.Contains(body, `"shop.example"`) {
		t.Errorf("list: %s", body)
	}
	if code, _ := c.do("DELETE", "/api/bypass/shop.example", "", alice); code != 204 {
		t.Errorf("end: %d", code)
	}
	if code, _ := c.do("DELETE", "/api/bypass/shop.example", "", alice); code != 404 {
		t.Errorf("end twice: %d", code)
	}
	if code, body := c.do("POST", "/api/bypass", `{"host":"","ttl":"5m"}`, alice); code != 201 || !strings.Contains(body, `"host": "*"`) {
		t.Errorf("all hosts: %d %s", code, body)
	}
	if code, _ := c.do("DELETE", "/api/bypass/all", "", alice); code != 204 {
		t.Errorf("end for all hosts: %d", code)
	}
}

const countryRule = `id: geo-only-shop
title: The shop only from DE, CH and AT
when: >
  req.host_normalized == "shop.example"
  && !(client.country in ["DE", "CH", "AT"])
action: block
`

func TestDashboardPolicies(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	e.a.Config().PoliciesDir = filepath.Join(dir, "policies")
	c := dashboardActions(t, e)

	if code, body := c.do("POST", "/api/policies", "id: bad\nwhen: req.nothing(", nil); code != 422 {
		t.Errorf("broken rule: %d %s", code, body)
	}
	if code, body := c.do("POST", "/api/policies", "id: ../evil\nwhen: 'true'\naction: block\n", nil); code != 422 {
		t.Errorf("path in the id: %d %s", code, body)
	}
	if code, body := c.do("POST", "/api/policies", countryRule, nil); code != 201 {
		t.Fatalf("add: %d %s", code, body)
	}
	st, ok := e.a.findRule("geo-only-shop")
	if !ok || st.Mode != "shadow" {
		t.Fatalf("a new rule starts in shadow: %v %+v", ok, st)
	}
	_, body := c.do("GET", "/api/policies", "", nil)
	var list []CustomPolicy
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 1 {
		t.Fatalf("%v %s", err, body)
	}
	if list[0].Source != countryRule || !list[0].Loaded {
		t.Errorf("source does not come back as written:\n%q\nwant\n%q", list[0].Source, countryRule)
	}
	// The same id replaces it.
	if code, body := c.do("POST", "/api/policies", strings.ReplaceAll(countryRule, "block", "tarpit"), nil); code != 201 {
		t.Fatalf("edit: %d %s", code, body)
	}
	if st, _ := e.a.findRule("geo-only-shop"); st.Action != "tarpit" {
		t.Errorf("edited: %+v", st)
	}
	// A rule from the files stays where it is.
	if code, body := c.do("POST", "/api/policies", "id: allow-internal-health\nwhen: 'true'\naction: allow\n", nil); code != 409 {
		t.Errorf("taking over a loaded rule: %d %s", code, body)
	}
	if code, body := c.do("PATCH", "/api/rules/geo-only-shop", `{"mode":"enforce"}`, nil); code != 200 {
		t.Fatalf("mode: %d %s", code, body)
	}
	if st, _ := e.a.findRule("geo-only-shop"); st.Mode != "enforce" {
		t.Errorf("mode: %+v", st)
	}
	// An edit saved with mode=keep stays in enforce; one saved without goes back to shadow.
	if code, body := c.do("POST", "/api/policies?mode=keep", countryRule, nil); code != 201 {
		t.Fatalf("edit, keep: %d %s", code, body)
	}
	if st, _ := e.a.findRule("geo-only-shop"); st.Mode != "enforce" || st.Action != "block" {
		t.Errorf("keep: %+v", st)
	}
	if code, body := c.do("POST", "/api/policies", countryRule, nil); code != 201 {
		t.Fatalf("edit, shadow: %d %s", code, body)
	}
	if st, _ := e.a.findRule("geo-only-shop"); st.Mode != "shadow" {
		t.Errorf("an edit without keep: %+v", st)
	}
	// keep on a new id: a new rule, in shadow.
	if code, body := c.do("POST", "/api/policies?mode=keep", strings.ReplaceAll(countryRule, "geo-only-shop", "geo-only-shop-2"), nil); code != 201 {
		t.Fatalf("new, keep: %d %s", code, body)
	}
	if st, _ := e.a.findRule("geo-only-shop-2"); st.Mode != "shadow" {
		t.Errorf("a new rule with keep: %+v", st)
	}
	if code, _ := c.do("DELETE", "/api/policies/geo-only-shop-2", "", nil); code != 204 {
		t.Errorf("delete the second: %d", code)
	}
	if code, body := c.do("POST", "/api/policies?mode=maybe", countryRule, nil); code != 400 {
		t.Errorf("a mode that is none: %d %s", code, body)
	}
	if code, _ := c.do("DELETE", "/api/policies/geo-only-shop", "", nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if _, ok := e.a.findRule("geo-only-shop"); ok {
		t.Error("still loaded")
	}
	if code, _ := c.do("DELETE", "/api/policies/geo-only-shop", "", nil); code != 404 {
		t.Errorf("delete twice: %d", code)
	}

	// A rule copied from a policy file, with "rules:" around it, is stored
	// once wrapped, not twice.
	for name, src := range map[string]string{
		"block": "# policies/shop.yaml\nrules:\n  - id: wrapped-shop\n    when: >\n      req.host_normalized == \"shop.example\"\n      && client.asn != 64500\n    action: block\n",
		"flow":  "rules: [{id: wrapped-shop, when: 'client.asn != 64500', action: block}]\n",
	} {
		if code, body := c.do("POST", "/api/policies", src, nil); code != 201 {
			t.Fatalf("%s: add wrapped: %d %s", name, code, body)
		}
		if st, ok := e.a.findRule("wrapped-shop"); !ok || st.Action != "block" {
			t.Errorf("%s: wrapped rule not loaded: %v %+v", name, ok, st)
		}
		_, body := c.do("GET", "/api/policies", "", nil)
		var list []CustomPolicy
		if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 1 || list[0].Error != "" ||
			strings.Contains(list[0].Source, "rules:") || !strings.HasPrefix(list[0].Source, "id: wrapped-shop\n") {
			t.Errorf("%s: %v %s", name, err, body)
		}
		if code, _ := c.do("DELETE", "/api/policies/wrapped-shop", "", nil); code != 204 {
			t.Errorf("%s: delete wrapped: %d", name, code)
		}
	}

	// One stored before that fix does not load: the list says why, and it
	// can still be deleted.
	broken := "rules:\n  - rules:\n      - id: twice-wrapped\n        when: 'true'\n"
	if err := os.WriteFile(filepath.Join(e.a.Config().PoliciesDir, "twice-wrapped.yml"), []byte(broken), 0o640); err != nil {
		t.Fatal(err)
	}
	_, body = c.do("GET", "/api/policies", "", nil)
	list = nil
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 1 || list[0].Loaded || list[0].Error != "rule without id" {
		t.Errorf("a rule that does not load: %v %s", err, body)
	}
	if code, _ := c.do("DELETE", "/api/policies/twice-wrapped", "", nil); code != 204 {
		t.Errorf("delete one that does not load: %d", code)
	}
}

func TestDashboardClientActions(t *testing.T) {
	e := setup(t)
	e.a.Config().PoliciesDir = filepath.Join(t.TempDir(), "policies")
	c := dashboardActions(t, e)
	tracker := e.a.Edge.Tracker
	ip := netip.MustParseAddr("203.0.113.9")
	tracker.ObserveRequest(ip, "/", 1)
	tracker.ObserveResponse(ip, 403, 500, 0, 0)
	e.a.Edge.Blocklist.Add(state.KernelPrefix(ip), time.Minute, "test")

	if st, _ := tracker.Lookup(ip); st.Penalty == 0 {
		t.Fatal("no penalty to forgive")
	}
	if code, _ := c.do("POST", "/api/clients/203.0.113.9/forgive", "", func(r *http.Request) {
		r.Header.Set("Origin", "https://evil.example")
		r.Header.Set("Sec-Fetch-Site", "cross-site") // as a browser sends it from there
	}); code != 403 {
		t.Errorf("forgiven from another origin: %d", code)
	}
	if code, body := c.do("POST", "/api/clients/203.0.113.9/forgive", "", nil); code != 204 {
		t.Fatalf("forgive: %d %s", code, body)
	}
	if st, _ := tracker.Lookup(ip); st.Penalty != 0 {
		t.Errorf("penalty %v", st.Penalty)
	}
	if e.a.Edge.Blocklist.Remove(state.KernelPrefix(ip)) {
		t.Error("still on the kernel blocklist")
	}

	// Whatever a request called its client, a rule only gets a parsed address.
	for _, bad := range []string{"not-an-ip", "1.2.3.4%22)%20||%20true%20||%20(%22", "fe80::1%25eth0", "1.2.3.4/32"} {
		if code, _ := c.do("POST", "/api/clients/"+bad+"/allow", "", nil); code < 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, body := c.do("POST", "/api/clients/203.0.113.9/allow", "", nil); code != 201 {
		t.Fatalf("allow: %d %s", code, body)
	}
	st, ok := e.a.findRule("allow-client-203-0-113-9")
	if !ok || st.Mode != "enforce" || st.Action != "allow" {
		t.Fatalf("%v %+v", ok, st)
	}
	if code, body := c.do("POST", "/api/clients/2001:db8::7/allow", "", nil); code != 201 {
		t.Errorf("IPv6: %d %s", code, body)
	}
	if _, ok := e.a.findRule("allow-client-2001-db8--7"); !ok {
		t.Error("IPv6 rule not loaded")
	}
	// It goes like any added rule.
	if code, _ := c.do("DELETE", "/api/policies/allow-client-203-0-113-9", "", nil); code != 204 {
		t.Errorf("delete: %d", code)
	}

	// With pseudonyms, the rule's id and title (what decisions record) name
	// a pseudonym; its condition holds the address it lets through.
	e.a.Edge.Privacy, _ = privacy.New(nil)
	if code, body := c.do("POST", "/api/clients/203.0.113.10/allow", "", nil); code != 201 {
		t.Fatalf("allow with pseudonyms: %d %s", code, body)
	}
	id := "allow-client-" + e.a.Edge.Privacy.Stable("203.0.113.10")
	if st, ok := e.a.findRule(id); !ok || strings.Contains(st.Title, "203.0.113.10") {
		t.Fatalf("the rule with pseudonyms: %v %+v", ok, st)
	}
	if _, ok := e.a.findRule("allow-client-203-0-113-10"); ok {
		t.Fatal("the rule's id names the address")
	}
}

func TestDashboardReload(t *testing.T) {
	e := setup(t)
	c := dashboardActions(t, e)
	if code, body := c.do("POST", "/api/reload", "", nil); code != 200 || !strings.Contains(body, "policies") {
		t.Errorf("reload: %d %s", code, body)
	}
	if code, _ := c.do("POST", "/api/sigma/sync", "", nil); code != 409 {
		t.Errorf("sync without sigma.sync: %d", code)
	}
}

// Names are added and removed at runtime; those in tempeh.yaml stay.
func TestHostsEndpoints(t *testing.T) {
	e := setup(t)
	var rep HostsReport
	if code := e.call("GET", "/v1/hosts", "reader", nil, &rep); code != 200 || !rep.Any {
		t.Fatalf("before: %d %+v", code, rep)
	}
	body := []byte(`{"names": ["Shop.Example.com.", "*.example.org", "shop.example.com"]}`)
	if code := e.call("POST", "/v1/hosts", "admin", body, &rep); code != 200 || rep.Any || len(rep.Added) != 2 ||
		rep.Added[0].Name != "*.example.org" || rep.Added[1].Name != "shop.example.com" || rep.Added[1].By != "admin api" {
		t.Fatalf("added: %d %+v", code, rep)
	}
	if !e.a.Edge.Serves("a.example.org") || e.a.Edge.Serves("evil.example") {
		t.Fatal("not what is served")
	}
	if code := e.call("POST", "/v1/hosts", "admin", []byte(`{"names": ["a b"]}`), nil); code != 400 {
		t.Fatalf("a bad name: %d", code)
	}
	if code := e.call("POST", "/v1/hosts", "reader", body, nil); code != 403 {
		t.Fatalf("with the read token: %d", code)
	}
	if code := e.call("DELETE", "/v1/hosts/shop.example.com", "admin", nil, nil); code != 204 {
		t.Fatalf("remove: %d", code)
	}
	if code := e.call("DELETE", "/v1/hosts/shop.example.com", "admin", nil, nil); code != 404 {
		t.Fatalf("removed twice: %d", code)
	}
}

// From the dashboard only with actions, and the user is who added it.
func TestDashboardHostsActions(t *testing.T) {
	e := setup(t)
	c := dashboardActions(t, e)
	if code, body := c.do("POST", "/api/hosts", `{"names": ["shop.example.com"]}`, func(r *http.Request) { r.Header.Del(actionHeader) }); code != 403 {
		t.Fatalf("without the action header: %d %s", code, body)
	}
	if code, body := c.do("POST", "/api/hosts", `{"names": ["shop.example.com"]}`, nil); code != 200 || !strings.Contains(body, `"by": "bob"`) {
		t.Fatalf("from the page: %d %s", code, body)
	}
	if code, _ := c.do("GET", "/api/hosts", "", nil); code != 200 {
		t.Fatalf("list: %d", code)
	}
}

// Routes are added and removed at runtime; those in tempeh.yaml stay, a
// link-local, metadata or loopback upstream is refused (as a name too), and
// credentials are never shown.
func TestRoutesEndpoints(t *testing.T) {
	e := setup(t)
	var rep RoutesReport
	if code := e.call("GET", "/v1/routes", "reader", nil, &rep); code != 200 || rep.Main == "" || len(rep.Added) != 0 {
		t.Fatalf("before: %d %+v", code, rep)
	}
	e.call("POST", "/v1/hosts", "admin", []byte(`{"names": ["shop.example.com"]}`), nil)
	body := []byte(`{"host": "Ext.Example.net", "upstream": "https://user:secret@svc.example.org/app?x=1", "send_host": "upstream"}`)
	if code := e.call("POST", "/v1/routes", "admin", body, &rep); code != 200 || len(rep.Added) != 1 ||
		rep.Added[0].Host != "ext.example.net" || rep.Added[0].Upstream != "https://svc.example.org/app" {
		t.Fatalf("added: %d %+v", code, rep)
	}
	if !e.a.Edge.Serves("ext.example.net") {
		t.Fatal("a route for a name that is not served")
	}
	var hosts HostsReport
	e.call("GET", "/v1/hosts", "reader", nil, &hosts)
	if hosts.Via["ext.example.net"] != "https://svc.example.org/app" || hosts.Via["shop.example.com"] != "" || hosts.Main == "" {
		t.Fatalf("where the hosts go: %+v", hosts)
	}
	for name, bad := range map[string]string{
		"metadata":            `{"host": "m.example.net", "upstream": "http://169.254.169.254/"}`,
		"metadata v6":         `{"host": "m.example.net", "upstream": "http://[fd00:ec2::254]/"}`,
		"loopback":            `{"host": "m.example.net", "upstream": "http://127.0.0.1:9100/"}`,
		"a name for loopback": `{"host": "m.example.net", "upstream": "http://localhost:9100/"}`,
		"no scheme":           `{"host": "m.example.net", "upstream": "svc.example.org"}`,
		"bad verify":          `{"host": "m.example.net", "upstream": "https://svc.example.org", "tls_verify": "maybe"}`,
		"bad host":            `{"host": "a b", "upstream": "https://svc.example.org"}`,
	} {
		if code := e.call("POST", "/v1/routes", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := e.call("DELETE", "/v1/routes/ext.example.net", "admin", nil, nil); code != 204 {
		t.Fatalf("remove: %d", code)
	}
	if code := e.call("DELETE", "/v1/routes/ext.example.net", "admin", nil, nil); code != 404 {
		t.Fatalf("removed twice: %d", code)
	}
}

func TestBotsEndpoints(t *testing.T) {
	e := setup(t)
	var rep BotsReport
	if code := e.call("GET", "/v1/bots", "reader", nil, &rep); code != 200 || len(rep.Rules) != 0 || len(rep.Catalog) == 0 || len(rep.Categories) == 0 {
		t.Fatalf("before: %d %+v", code, rep)
	}
	if code := e.call("PUT", "/v1/bots/ai_crawler", "reader", []byte(`{"action": "block"}`), nil); code != 403 {
		t.Errorf("a reader set a rule: %d", code)
	}
	if code := e.call("PUT", "/v1/bots/ai_crawler", "admin", []byte(`{"action": "block"}`), &rep); code != 200 ||
		len(rep.Rules) != 1 || rep.Rules[0].Action != "block" || rep.Rules[0].By != "admin api" {
		t.Fatalf("set: %d %+v", code, rep)
	}
	for name, c := range map[string][2]string{
		"bad action":   {"/v1/bots/ai_crawler", `{"action": "maybe"}`},
		"browser":      {"/v1/bots/browser", `{"action": "block"}`},
		"no category":  {"/v1/bots/whatever", `{"action": "block"}`},
		"invalid json": {"/v1/bots/seo", `{`},
	} {
		if code := e.call("PUT", c[0], "admin", []byte(c[1]), nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := e.call("DELETE", "/v1/bots/ai_crawler", "admin", nil, &rep); code != 200 || len(rep.Rules) != 0 {
		t.Fatalf("remove: %d %+v", code, rep)
	}
}
