package api

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// A host's routes on the dashboard: read as tempeh.yaml has them (nothing
// there yet), planned, saved on what was read, guarded where the
// dashboard gave the addresses, refused once someone changed them since.
func TestRoutesEditor(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	var src RoutesSource
	code, b := c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	if code != 200 || json.Unmarshal([]byte(b), &src) != nil || src.Exists || src.Version != "absent" || !src.Writes {
		t.Fatalf("source: %d %s", code, b)
	}
	draft := `{"version":"absent","routes":[
		{"name":"api","path":"/api","methods":["get","GET","post"],"upstream":["http://192.0.2.10:8080",{"url":"http://192.0.2.11:8080","weight":3}]},
		{"when":"  req.method == \"GET\"  ","upstream":"http://192.0.2.12:8080"}]}`
	var p RoutingPlan
	code, b = c.do("POST", "/api/routes/shop.example.com/plan", draft, nil)
	if code != 200 || json.Unmarshal([]byte(b), &p) != nil || p.Error != "" || !p.Changed || !strings.Contains(p.YAML, "shop.example.com:") {
		t.Fatalf("plan: %d %s", code, b)
	}
	if !strings.Contains(strings.Join(p.Warnings, ";"), "no route takes every request") {
		t.Errorf("warnings: %v", p.Warnings)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "192.0.2.10") {
		t.Fatal("the plan wrote the file")
	}

	code, b = c.do("PUT", "/api/routes/shop.example.com", draft, nil)
	if code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "  shop.example.com:\n    - name: api\n      path: /api\n      methods:\n        - GET\n        - POST\n      upstream:\n        - http://192.0.2.10:8080\n        - url: http://192.0.2.11:8080\n          weight: 3\n      guarded: true\n")
	fileHas(t, path, "    - when: req.method == \"GET\"\n      upstream: http://192.0.2.12:8080\n      guarded: true\n")
	if len(e.a.Config().Routes["shop.example.com"]) != 2 {
		t.Fatalf("not taken up: %+v", e.a.Config().Routes)
	}

	// Saved again on the old version: someone (this save) changed it since.
	if code, b := c.do("PUT", "/api/routes/shop.example.com", draft, nil); code != 409 || !strings.Contains(b, "changed") {
		t.Errorf("a stale save: %d %s", code, b)
	}
	// A guarded route may not reach this host's loopback.
	code, b = c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	bad := `{"version":"` + src.Version + `","routes":[{"upstream":"http://127.0.0.1:9000"}]}`
	if code, b := c.do("PUT", "/api/routes/shop.example.com", bad, nil); code != 400 || !strings.Contains(b, "loopback") {
		t.Errorf("loopback: %d %s", code, b)
	}
	// Two routes of one name.
	dup := `{"version":"` + src.Version + `","routes":[{"name":"a","upstream":"http://192.0.2.1"},{"name":"a","upstream":"http://192.0.2.2"}]}`
	if code, b := c.do("PUT", "/api/routes/shop.example.com", dup, nil); code != 400 || !strings.Contains(b, "taken") {
		t.Errorf("a name twice: %d %s", code, b)
	}
}

// A route written by hand keeps having no guard while the dashboard keeps
// its addresses, and gets one when it changes them; a URL's password is
// never shown, and stays in the file when sent back as shown.
func TestRoutesEditorKeepsFile(t *testing.T) {
	e := setupWith(t, "routes:\n  shop.example.com: {upstream: \"https://u:pw@origin.example.net:8443/?t=1\"}\n")
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	var src RoutesSource
	_, b := c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	if err := json.Unmarshal([]byte(b), &src); err != nil || strings.Contains(b, "pw") || src.Routes[0].Upstream[0].Secret == "" {
		t.Fatalf("source: %v %s", err, b)
	}
	src.Routes[0].Path = "/shop"
	body, _ := json.Marshal(RoutesChange{Routes: src.Routes, Version: src.Version})
	if code, b := c.do("PUT", "/api/routes/shop.example.com", string(body), nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "https://u:pw@origin.example.net:8443/?t=1")
	fileLacks(t, path, "guarded")
	_, b = c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	src.Routes[0].Upstream = UpstreamDoc{{URL: "http://192.0.2.20:8080"}}
	body, _ = json.Marshal(RoutesChange{Routes: src.Routes, Version: src.Version})
	if code, b := c.do("PUT", "/api/routes/shop.example.com", string(body), nil); code != 200 {
		t.Fatalf("new address: %d %s", code, b)
	}
	fileHas(t, path, "guarded: true")
}

// Backends: saved, named by routes, not removed while they are.
func TestBackendsEditor(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, b := c.do("PUT", "/api/backends/api", `{"version":"absent","backend":{"upstream":"http://192.0.2.30:8080","health":{"path":"/healthz"}}}`, nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "backends:\n  api:\n    upstream: http://192.0.2.30:8080\n    health:\n      path: /healthz\n    guarded: true\n")
	if code, b := c.do("PUT", "/api/routes/shop.example.com", `{"version":"absent","routes":[{"backend":"api"}]}`, nil); code != 200 {
		t.Fatalf("a route naming it: %d %s", code, b)
	}
	var src BackendSource
	_, b := c.do("GET", "/api/backends/api/source", "", nil)
	if json.Unmarshal([]byte(b), &src) != nil || len(src.UsedBy) != 1 || src.UsedBy[0] != "shop.example.com" {
		t.Fatalf("used by: %s", b)
	}
	if code, b := c.do("DELETE", "/api/backends/api?version="+src.Version, "", nil); code != 409 || !strings.Contains(b, "shop.example.com") {
		t.Errorf("remove while named: %d %s", code, b)
	}
}

// A change to the host the dashboard is opened under needs the host typed,
// and is undone unless the page confirms it in time.
func TestRoutesProtectedHost(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	draft := `{"version":"absent","routes":[{"upstream":"http://192.0.2.40:8080"}]`
	if code, b := c.do("PUT", "/api/routes/"+dashHost, draft+`}`, nil); code != 428 || !strings.Contains(b, "confirm") {
		t.Fatalf("unconfirmed: %d %s", code, b)
	}
	revertAfter = 300 * time.Millisecond
	t.Cleanup(func() { revertAfter = 60 * time.Second })
	var saved RoutesSaved
	code, b := c.do("PUT", "/api/routes/"+dashHost, draft+`,"confirm":"`+dashHost+`"}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &saved) != nil || saved.Revert == "" {
		t.Fatalf("confirmed: %d %s", code, b)
	}
	fileHas(t, path, "192.0.2.40")
	time.Sleep(time.Second)
	fileLacks(t, path, "192.0.2.40") // not confirmed through the new route: undone

	// Confirmed in time, it stays.
	code, b = c.do("PUT", "/api/routes/"+dashHost, draft+`,"confirm":"`+dashHost+`"}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &saved) != nil {
		t.Fatalf("again: %d %s", code, b)
	}
	if code, b := c.do("POST", "/api/routing/confirm/"+saved.Revert, "", nil); code != 204 {
		t.Fatalf("confirm: %d %s", code, b)
	}
	time.Sleep(time.Second)
	fileHas(t, path, "192.0.2.40")
}

// A URL shown without its password gets back its own, never another
// address's that looks the same; an unguarded route stays so only while
// all its connections go where they went (its health check's port too).
func TestRoutesEditorSecretsAndGuard(t *testing.T) {
	e := setupWith(t, "routes:\n  shop.example.com:\n    - {path: /a, upstream: \"http://admin:one@192.0.2.50:8080\"}\n    - {upstream: \"http://guest:two@192.0.2.50:8080\"}\n")
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	var src RoutesSource
	_, b := c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	if err := json.Unmarshal([]byte(b), &src); err != nil || src.Routes[0].Upstream[0].Secret == src.Routes[1].Upstream[0].Secret {
		t.Fatalf("source: %v %s", err, b)
	}
	src.Routes[0], src.Routes[1] = src.Routes[1], src.Routes[0] // moved: each keeps its own
	src.Routes[0].Path, src.Routes[1].Path = "/b", ""
	body, _ := json.Marshal(RoutesChange{Routes: src.Routes, Version: src.Version})
	if code, b := c.do("PUT", "/api/routes/shop.example.com", string(body), nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "    - path: /b\n      upstream: http://guest:two@192.0.2.50:8080\n")
	fileHas(t, path, "    - upstream: http://admin:one@192.0.2.50:8080\n")
	fileLacks(t, path, "guarded")

	// The same addresses, a health check on another port: guarded.
	_, b = c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	src.Routes[1].Health = &HealthDoc{Path: "/health", Port: 9000}
	body, _ = json.Marshal(RoutesChange{Routes: src.Routes, Version: src.Version})
	if code, b := c.do("PUT", "/api/routes/shop.example.com", string(body), nil); code != 200 {
		t.Fatalf("health port: %d %s", code, b)
	}
	fileHas(t, path, "      guarded: true\n")

	// An error that quotes the URL does not show its password.
	_, b = c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	src.Routes[0].SNIFromHost = true // needs https://: the check names the URL
	body, _ = json.Marshal(RoutesChange{Routes: src.Routes, Version: src.Version})
	if code, b := c.do("POST", "/api/routes/shop.example.com/plan", string(body), nil); code != 200 || strings.Contains(b, "two@") || strings.Contains(b, "one@") {
		t.Errorf("plan error: %d %s", code, b)
	}
}

// A confirmation that reaches another worker than the one that saved is
// left in the config history, where that one finds it.
func TestRevertConfirmedElsewhere(t *testing.T) {
	e := setup(t)
	withConfigFile(t, e)
	if e.a.ConfigFile.History == "" {
		t.Skip("no config history here")
	}
	e.a.markConfirmed(context.Background(), "abcdef0123456789ab")
	if !e.a.confirmedElsewhere("abcdef0123456789ab") || e.a.confirmedElsewhere("abcdef0123456789ab") {
		t.Error("a confirmation left by another worker, found once")
	}
}
