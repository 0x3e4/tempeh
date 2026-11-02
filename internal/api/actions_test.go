package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		"a sibling site":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"another origin":     func(r *http.Request) { r.Header.Set("Origin", "https://evil.example"); r.Header.Del("Sec-Fetch-Site") },
		"no origin":          func(r *http.Request) { r.Header.Del("Origin"); r.Header.Del("Sec-Fetch-Site") },
		"an empty origin":    func(r *http.Request) { r.Header.Set("Origin", "null") },
		"without the header": func(r *http.Request) { r.Header.Del(actionHeader) },
		"without a user":     func(r *http.Request) { r.Header.Del("X-authentik-username") },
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
	if code, _ := c.do("POST", "/api/bans", `{"kind":"ip","value":"203.0.113.11"}`, nil); code != 403 || banned() != 1 {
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
	if code, _ := c.do("DELETE", "/api/policies/geo-only-shop", "", nil); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if _, ok := e.a.findRule("geo-only-shop"); ok {
		t.Error("still loaded")
	}
	if code, _ := c.do("DELETE", "/api/policies/geo-only-shop", "", nil); code != 404 {
		t.Errorf("delete twice: %d", code)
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
	if code := e.call("POST", "/v1/hosts", "reader", body, nil); code != 401 {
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
