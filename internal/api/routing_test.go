package api

import (
	"context"
	"encoding/json"
	"fmt"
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
	e := setupWith(t, "routes:\n  shop.example.com: {upstream: \"https://u:pw@origin.example.net:8443/?t=1\", post_quantum: require}\n")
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
	fileHas(t, path, "post_quantum: require") // a field the page shows no more than any other stays
	fileLacks(t, path, "guarded")
	_, b = c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	src.Routes[0].Upstream = UpstreamDoc{{URL: "https://192.0.2.20:8443"}} // https: post_quantum: require stays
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
	if code, b := c.do("PUT", "/api/backends/api", `{"version":"absent","backend":{"upstream":"http://192.0.2.30:8080","post_quantum":"require"}}`, nil); code != 400 || !strings.Contains(b, "https") {
		t.Errorf("post-quantum required of a plain upstream: %d %s", code, b)
	}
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
	var saved RoutesSaved
	code, b := c.do("PUT", "/api/routes/"+dashHost, draft+`,"confirm":"`+dashHost+`"}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &saved) != nil || saved.Revert == "" {
		t.Fatalf("confirmed: %d %s", code, b)
	}
	fileHas(t, path, "192.0.2.40")
	timeOut(t, e.a, saved.Revert)
	if !waitFor(func() bool { b, _ := os.ReadFile(path); return !strings.Contains(string(b), "192.0.2.40") }) {
		t.Fatal("not confirmed through the new route, and not undone")
	}

	// Confirmed in time, it stays.
	code, b = c.do("PUT", "/api/routes/"+dashHost, draft+`,"confirm":"`+dashHost+`"}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &saved) != nil {
		t.Fatalf("again: %d %s", code, b)
	}
	if code, b := c.do("POST", "/api/routing/confirm/"+saved.Revert, "", nil); code != 204 {
		t.Fatalf("confirm: %d %s", code, b)
	}
	if pending(e.a, saved.Revert) != nil {
		t.Fatal("confirmed, and still to be undone")
	}
	fileHas(t, path, "192.0.2.40")
}

// pending is the timer that undoes a change unless the page confirms it.
func pending(a *API, id string) *time.Timer {
	a.reverts.mu.Lock()
	defer a.reverts.mu.Unlock()
	return a.reverts.m[id]
}

// timeOut ends the time a change has to be confirmed in.
func timeOut(t *testing.T, a *API, id string) {
	t.Helper()
	tm := pending(a, id)
	if tm == nil {
		t.Fatalf("no change %q waits to be confirmed", id)
	}
	tm.Reset(0)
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

// The route tester says which route a pasted request takes now and with a
// draft; a plan says which recent requests of the host the draft sends
// elsewhere, and how many would get 404.
func TestRoutesTryAndMoves(t *testing.T) {
	e := setupWith(t, "routes:\n  shop.example.com:\n    - {name: api, path: /api, upstream: http://192.0.2.1:8080}\n    - {upstream: http://192.0.2.2:8080}\n")
	withConfigFile(t, e)
	c := dashboardActions(t, e)
	for i, p := range []string{"/api/orders", "/shop", "/api"} {
		e.a.Edge.Events.Record(event(fmt.Sprint(i), "203.0.113.7", p, 0, "allow", 200))
	}
	var tried RoutesTried
	code, b := c.do("POST", "/api/routes/shop.example.com/try",
		`{"routes":[{"path":"/v2","upstream":"http://192.0.2.3"},{"name":"rest","upstream":"http://192.0.2.2"}],"request":{"method":"get","path":"/api/orders?x=1"}}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &tried) != nil || tried.Now == nil || tried.Now.Index != 0 || tried.Draft.Index != 1 || tried.Draft.Name != "rest" {
		t.Fatalf("try: %d %s", code, b)
	}

	var p RoutingPlan
	code, b = c.do("POST", "/api/routes/shop.example.com/plan", `{"version":"x","routes":[{"name":"api","path":"/api","upstream":"http://192.0.2.1:8080"}]}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &p) != nil || p.Moves == nil {
		t.Fatalf("plan: %d %s", code, b)
	}
	if p.Moves.Seen != 3 || p.Moves.Moved != 1 || p.Moves.ToNone != 1 || len(p.Moves.Samples) != 1 || p.Moves.Samples[0].Path != "/shop" ||
		p.Moves.Samples[0].From != "route 2" || p.Moves.Samples[0].To != "no route (404)" {
		t.Errorf("moves: %+v", p.Moves)
	}
}

// A host's routes as they were before each change of them, the newest
// first; a draft taken from one brings back its URLs' passwords too.
func TestRoutesVersions(t *testing.T) {
	e := setupWith(t, "routes:\n  shop.example.com: {upstream: \"http://u:old@192.0.2.60:8080\"}\n")
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	var src RoutesSource
	_, b := c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	if code, b := c.do("PUT", "/api/routes/shop.example.com", `{"version":"`+src.Version+`","routes":[{"upstream":"http://192.0.2.61:8080"}]}`, nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	var vs []RoutesVersion
	code, b := c.do("GET", "/api/routes/shop.example.com/versions", "", nil)
	if code != 200 || json.Unmarshal([]byte(b), &vs) != nil || len(vs) != 1 || !vs[0].Exists || strings.Contains(b, "old") ||
		vs[0].Routes[0].Upstream[0].Secret == "" {
		t.Fatalf("versions: %d %s", code, b)
	}
	_, b = c.do("GET", "/api/routes/shop.example.com/source", "", nil)
	_ = json.Unmarshal([]byte(b), &src)
	body, _ := json.Marshal(RoutesChange{Routes: vs[0].Routes, Version: src.Version, From: vs[0].Name})
	if code, b := c.do("PUT", "/api/routes/shop.example.com", string(body), nil); code != 200 {
		t.Fatalf("restore: %d %s", code, b)
	}
	fileHas(t, path, "http://u:old@192.0.2.60:8080")
}

// The workers list says which run with this worker's routes: this one
// always; a change of routes changes what the heartbeat names.
func TestRoutingWorkers(t *testing.T) {
	e := setup(t)
	c := dashboardActions(t, e)
	var ws []RoutingWorker
	code, b := c.do("GET", "/api/routing/workers", "", nil)
	if code != 200 || json.Unmarshal([]byte(b), &ws) != nil || len(ws) == 0 || !ws[0].Self || ws[0].Same == nil || !*ws[0].Same {
		t.Fatalf("workers: %d %s", code, b)
	}
	before := RoutingHash(e.a.Config())
	e.a.Config().UpstreamAllow = []string{"127.0.0.1:3000"}
	if RoutingHash(e.a.Config()) == before {
		t.Error("the hash did not change with the routing")
	}
}

// A route put on top moves no request that still reaches its backend; a
// host under a *.domain is tried on the domain's routes now.
func TestMovesByDestination(t *testing.T) {
	e := setupWith(t, "backends:\n  web: {upstream: http://192.0.2.9:8080}\nroutes:\n  shop.example.com: {backend: web}\n  \"*.example.org\": {backend: web}\n")
	withConfigFile(t, e)
	c := dashboardActions(t, e)
	e.a.Edge.Events.Record(event("1", "203.0.113.7", "/x", 0, "allow", 200))
	var p RoutingPlan
	code, b := c.do("POST", "/api/routes/shop.example.com/plan", `{"version":"x","routes":[{"path":"/new","upstream":"http://192.0.2.10:8080"},{"backend":"web"}]}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &p) != nil || p.Moves == nil || p.Moves.Seen != 1 || p.Moves.Moved != 0 {
		t.Fatalf("a route on top: %d %s", code, b)
	}
	var tried RoutesTried
	code, b = c.do("POST", "/api/routes/a.example.org/try", `{"routes":[{"upstream":"http://192.0.2.11"}],"request":{"path":"/"}}`, nil)
	if code != 200 || json.Unmarshal([]byte(b), &tried) != nil || tried.Now == nil || tried.Now.Index != 0 {
		t.Fatalf("now under *.example.org: %d %s", code, b)
	}
	// A key mistyped is refused, not left out.
	if code, b := c.do("POST", "/api/routes/shop.example.com/plan", `{"version":"x","routes":[{"whne":"true","upstream":"http://192.0.2.10"}]}`, nil); code != 400 {
		t.Errorf("a mistyped key: %d %s", code, b)
	}
}
