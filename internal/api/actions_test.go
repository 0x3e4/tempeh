package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	} {
		if code, body := c.do("POST", "/api/bans", ban, edit); code != 403 || banned() != 0 {
			t.Errorf("%s: %d %s, %d bans", name, code, body, banned())
		}
	}
	if code, body := c.do("POST", "/api/bans", ban, nil); code != 201 || banned() != 1 {
		t.Fatalf("from the page: %d %s", code, body)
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
