package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"

	"gopkg.in/yaml.v3"
)

type env struct {
	t        *testing.T
	a        *API
	admin    *httptest.Server
	front    *httptest.Server
	dir      string
	modeFile string
}

func setup(t *testing.T) *env {
	t.Helper()
	return setupWith(t, "")
}

// setupWith is setup with more of tempeh.yaml, for the settings the edge
// takes at the start (trusted_proxies).
func setupWith(t *testing.T, extra string) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir()}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	t.Cleanup(upstream.Close)

	e.modeFile = filepath.Join(e.dir, "modes.json")
	cfgFile := filepath.Join(e.dir, "tempeh.yaml")
	yaml := "upstream: " + upstream.URL + "\npolicies: [../../policies]\n" +
		"sigma: {paths: [../../rules/sigma/local], custom_dir: " + filepath.Join(e.dir, "custom") + "}\n" +
		"state: {rule_modes_file: " + e.modeFile + "}\nevents: {path: \"\"}\nstats: {prometheus_top: 5}\n" + extra
	if err := os.WriteFile(cfgFile, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	modes, _ := state.NewRuleModes(e.modeFile)
	rs, _ := cfg.BuildRules(modes.All(), nil)
	eng := engine.New(rs)
	bans, _ := state.NewBans("")
	evlog, _ := events.Open(cfg.Events)
	srv, err := edge.New(cfg, eng, state.NewTracker(1000, time.Hour), bans, evlog, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv.Stats = stats.New(time.Hour, 16)
	srv.Stats.TrackHosts(nil, 4)
	srv.Blocklist = state.NewBlocklist(100)
	bans.OnChange = srv.Blocklist.Bump
	a := &API{Version: "1.2.3", Edge: srv, Token: "admin", ReadToken: "reader", Modes: modes, Started: time.Now(),
		Config: func() *config.Config { return cfg },
		Reload: func() (*config.Diagnostics, error) {
			rs, d := cfg.BuildRules(modes.All(), nil)
			eng.Swap(rs)
			return d, nil
		}}
	e.a = a
	e.admin = httptest.NewServer(a.Handler())
	e.front = httptest.NewServer(srv)
	t.Cleanup(e.admin.Close)
	t.Cleanup(e.front.Close)
	return e
}

func (e *env) call(method, path, token string, body []byte, out any) int {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.admin.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(data, out); err != nil {
			e.t.Fatalf("%s %s: %v: %s", method, path, err, data)
		}
	}
	return resp.StatusCode
}

func (e *env) browse(path string) {
	req, _ := http.NewRequest("GET", e.front.URL+path, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
}

const customRule = `title: Internal debug endpoint
id: 7e1f3b2a-0c4d-4e5f-8a9b-1c2d3e4f5a6b
status: stable
logsource: {category: webserver}
detection:
  selection:
    cs-uri-stem|startswith: '/debug/'
  condition: selection
level: critical
`

func TestTokens(t *testing.T) {
	e := setup(t)
	if code := e.call("GET", "/v1/stats", "reader", nil, nil); code != 200 {
		t.Errorf("read token on GET: %d", code)
	}
	if code := e.call("POST", "/v1/sigma", "reader", []byte(customRule), nil); code != 403 {
		t.Errorf("read token on POST: %d", code)
	}
	if code := e.call("GET", "/v1/stats", "nope", nil, nil); code != 401 {
		t.Errorf("bad token: %d", code)
	}
}

func TestUploadTestEnforceRemove(t *testing.T) {
	e := setup(t)
	e.browse("/debug/vars")
	e.browse("/")

	// Dry run against recorded traffic.
	var tr TestResult
	if code := e.call("POST", "/v1/sigma/test", "admin", []byte(customRule), &tr); code != 200 {
		t.Fatalf("test: %d", code)
	}
	if tr.Checked != 2 || tr.Matched != 1 || tr.Samples[0].URI != "/debug/vars" {
		t.Fatalf("test result %+v", tr)
	}

	// Upload: shadow by default even though the rule is stable.
	var st engine.RuleStat
	if code := e.call("POST", "/v1/sigma", "admin", []byte(customRule), &st); code != 201 || st.Mode != engine.ModeShadow {
		t.Fatalf("upload: %d %+v", code, st)
	}
	var custom []CustomRule
	e.call("GET", "/v1/sigma", "reader", nil, &custom)
	if len(custom) != 1 || !custom[0].Loaded {
		t.Fatalf("list: %+v", custom)
	}

	// Promote to enforce; the override is persisted.
	if code := e.call("PATCH", "/v1/rules/"+st.ID, "admin", []byte(`{"mode":"enforce"}`), &st); code != 200 || st.Mode != engine.ModeEnforce {
		t.Fatalf("enforce: %d %+v", code, st)
	}
	if data, _ := os.ReadFile(e.modeFile); !strings.Contains(string(data), `"enforce"`) {
		t.Errorf("mode not persisted: %s", data)
	}
	req, _ := http.NewRequest("GET", e.front.URL+"/debug/pprof", nil)
	req.Header.Set("Accept-Language", "en")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("enforced critical rule should block, got %d", resp.StatusCode)
	}

	// Edited and uploaded again with mode=keep, it stays in enforce.
	edited := strings.Replace(customRule, "'/debug/'", "'/debug'", 1)
	if code := e.call("POST", "/v1/sigma?mode=keep", "admin", []byte(edited), &st); code != 201 || st.Mode != engine.ModeEnforce {
		t.Fatalf("edit, keep: %d %+v", code, st)
	}
	if code := e.call("POST", "/v1/sigma?mode=keep&x=1", "reader", []byte(edited), nil); code != 403 {
		t.Errorf("a read token edits: %d", code)
	}

	if code := e.call("DELETE", "/v1/sigma/"+st.ID, "admin", nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code := e.call("PATCH", "/v1/rules/"+st.ID, "admin", []byte(`{"mode":"enforce"}`), nil); code != 404 {
		t.Errorf("rule should be gone, got %d", code)
	}
}

func TestUploadRejects(t *testing.T) {
	e := setup(t)
	cases := map[string]struct {
		body string
		code int
	}{
		"invalid":  {"title: x\ndetection: {condition: nope}\nlogsource: {category: webserver}", 422},
		"field":    {"id: a1\nlogsource: {category: webserver}\ndetection:\n  s: {Image: x}\n  condition: s", 422},
		"multi":    {customRule + "---\n" + customRule, 422},
		"bad id":   {strings.Replace(customRule, "id: 7e1f3b2a-0c4d-4e5f-8a9b-1c2d3e4f5a6b", "id: ../../etc/x", 1), 422},
		"conflict": {strings.Replace(customRule, "7e1f3b2a-0c4d-4e5f-8a9b-1c2d3e4f5a6b", "6f1e2a0c-7d43-4c55-9a1b-0d7b6c3e9a01", 1), 409},
	}
	for name, c := range cases {
		if code := e.call("POST", "/v1/sigma", "admin", []byte(c.body), nil); code != c.code {
			t.Errorf("%s: got %d, want %d", name, code, c.code)
		}
	}
}

func TestMetricsAuth(t *testing.T) {
	e := setup(t)
	if resp, _ := http.Get(e.admin.URL + "/metrics"); resp.StatusCode != 200 {
		t.Fatalf("metrics_auth off: %d", resp.StatusCode)
	}
	a := &API{Edge: nil, Token: "admin", ReadToken: "reader", MetricsAuth: true}
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	if resp, _ := http.Get(srv.URL + "/metrics"); resp.StatusCode != 401 {
		t.Errorf("metrics_auth on, no token: %d", resp.StatusCode)
	}
	if code := (&env{t: t, admin: srv}).call("GET", "/healthz", "", nil, nil); code != 200 {
		t.Errorf("healthz must stay open: %d", code)
	}
}

func TestEventsPaging(t *testing.T) {
	e := setup(t)
	for range 5 {
		e.browse("/")
	}
	page := func(query string) ([]events.Event, string, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", e.admin.URL+"/v1/events?"+query, nil)
		req.Header.Set("Authorization", "Bearer reader")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var evs []events.Event
		if err := json.NewDecoder(resp.Body).Decode(&evs); err != nil {
			t.Fatal(err)
		}
		return evs, resp.Header.Get("X-Offset"), resp.Header.Get("X-Total-Count")
	}
	first, off, total := page("limit=2")
	if len(first) != 2 || off != "0" || total != "5" {
		t.Fatalf("first page: %d events, offset %s, total %s", len(first), off, total)
	}
	second, off, _ := page("limit=2&before=" + first[1].Request.ID)
	if len(second) != 2 || off != "2" || second[0].Request.ID == first[1].Request.ID ||
		!second[0].Request.Time.Before(first[1].Request.Time) && second[0].Request.Time != first[1].Request.Time {
		t.Fatalf("second page: %d events, offset %s", len(second), off)
	}
	last, off, _ := page("limit=2&before=" + second[1].Request.ID)
	if len(last) != 1 || off != "4" {
		t.Fatalf("last page: %d events, offset %s", len(last), off)
	}
	if gone, _, _ := page("limit=2&before=nope"); len(gone) != 0 {
		t.Errorf("unknown cursor: %d events", len(gone))
	}
	if none, _, total := page("country=DE"); len(none) != 0 || total != "0" {
		t.Errorf("country filter: %d events, total %s", len(none), total)
	}
}

func TestDashboard(t *testing.T) {
	e := setup(t)
	e.browse("/")
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	do := func(method, path string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	resp, body := do("GET", "/")
	if resp.StatusCode != 200 || !strings.Contains(body, `src="app.js?v=`+assets.version+`"`) || !strings.Contains(body, `href="app.css?v=`+assets.version+`"`) {
		t.Fatalf("page: %d %.80q", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
		t.Errorf("csp: %q", csp)
	}
	for _, p := range []string{"/app.js", "/side.js", "/app.css", "/tokens.css", "/base.css", "/fonts/martian-mono-latin.woff2"} {
		if resp, _ := do("GET", p); resp.StatusCode != 200 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	// The files are kept and asked after (a 304 when unchanged), so a page
	// wears its styles at once; the page itself and the API never are.
	cssResp, _ := do("GET", "/app.css")
	tag := cssResp.Header.Get("ETag")
	if tag == "" || cssResp.Header.Get("Cache-Control") != "no-cache, no-transform" {
		t.Fatalf("app.css: etag %q, cache %q", tag, cssResp.Header.Get("Cache-Control"))
	}
	again, _ := http.NewRequest("GET", srv.URL+"/app.css", nil)
	again.Header.Set("If-None-Match", tag)
	if r, err := http.DefaultClient.Do(again); err != nil || r.StatusCode != http.StatusNotModified {
		t.Fatalf("app.css again: %v %v", r, err)
	}
	if other, _ := do("GET", "/tokens.css"); other.Header.Get("ETag") == tag {
		t.Error("two files, one ETag")
	}
	// Asked for with this version, a file is kept for good: the next
	// version is another address. A module asks for its siblings so too.
	if r, _ := do("GET", "/app.css?v="+assets.version); !strings.Contains(r.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("versioned app.css: %q", r.Header.Get("Cache-Control"))
	}
	if r, _ := do("GET", "/app.css?v=0123456789ab"); r.Header.Get("Cache-Control") != "no-cache, no-transform" {
		t.Errorf("another version's app.css: %q", r.Header.Get("Cache-Control"))
	}
	if _, js := do("GET", "/worldmap.js"); !strings.Contains(js, `"./map.js?v=`+assets.version+`"`) || strings.Contains(js, `from "./map.js"`) {
		t.Errorf("worldmap.js imports: %.300q", js)
	}
	if _, js := do("GET", "/app.js"); !strings.Contains(js, `import("./worldmap.js?v=`+assets.version+`")`) {
		t.Error("app.js imports worldmap.js without the version")
	}
	for _, p := range []string{"/", "/api/status"} {
		if r, _ := do("GET", p); r.Header.Get("Cache-Control") != "no-store, no-transform" || r.Header.Get("ETag") != "" {
			t.Errorf("%s: cache %q etag %q", p, r.Header.Get("Cache-Control"), r.Header.Get("ETag"))
		}
	}

	// The read endpoints work without a token.
	for _, p := range []string{"/api/status", "/api/stats?window=1h", "/api/rules", "/api/bans", "/api/events?limit=5"} {
		if resp, body := do("GET", p); resp.StatusCode != 200 || !json.Valid([]byte(body)) {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	var evs []events.Event
	_, body = do("GET", "/api/events?limit=1")
	if err := json.Unmarshal([]byte(body), &evs); err != nil || len(evs) != 1 {
		t.Fatalf("events: %v %d", err, len(evs))
	}
	if resp, _ := do("GET", "/api/events/"+evs[0].Request.ID); resp.StatusCode != 200 {
		t.Errorf("event by id: %d", resp.StatusCode)
	}

	// Nothing writes, and nothing else of the admin API is reachable.
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/bans"}, {"DELETE", "/api/bans/x"}, {"POST", "/api/reload"}, {"PATCH", "/api/rules/x"},
		{"GET", "/api/blocklist"}, {"GET", "/api/clients/127.0.0.1"}, {"GET", "/v1/status"}, {"GET", "/metrics"},
		{"GET", "/fonts/"},
	} {
		if resp, _ := do(c.method, c.path); resp.StatusCode < 400 {
			t.Errorf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
}

var promLine = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? [-+0-9.eEInf]+$`)

func TestMetricsAndStats(t *testing.T) {
	e := setup(t)
	e.browse("/")
	e.browse("/.env")
	e.browse("/%ff%fe.env") // invalid UTF-8 once decoded; must not break the scrape

	resp, err := http.Get(e.admin.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !utf8.Valid(body) {
		t.Error("metrics are not valid UTF-8; Prometheus rejects the whole scrape")
	}
	for _, l := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if !strings.HasPrefix(l, "#") && !promLine.MatchString(l) {
			t.Errorf("invalid exposition line: %q", l)
		}
	}
	for _, want := range []string{
		`tempeh_requests_total{action="allow",category="browser"} 2`,
		`tempeh_requests_total{action="block",category="browser"} 1`,
		`tempeh_rule_hits_total{rule="sensitive-files"`,
		`tempeh_evaluation_seconds_count 3`,
		`tempeh_top_requests{dimension="blocked_paths",key="/.env"} 1`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("metrics missing %q", want)
		}
	}

	var rep stats.Report
	e.call("GET", "/v1/stats?window=3600", "reader", nil, &rep)
	if rep.Totals["requests"] != 3 || rep.Top[stats.BlockedPaths][0].Key != "/.env" {
		t.Errorf("stats %+v", rep)
	}
}

func TestBlocklistLongPoll(t *testing.T) {
	e := setup(t)
	var bl Blocklist
	e.call("GET", "/v1/blocklist", "reader", nil, &bl)
	if len(bl.Entries) != 0 {
		t.Fatalf("initial %+v", bl)
	}

	// A waiting request returns as soon as a ban is added.
	got := make(chan Blocklist, 1)
	go func() {
		var b Blocklist
		e.call("GET", "/v1/blocklist?since="+jsonNum(bl.Version)+"&wait=10s", "reader", nil, &b)
		got <- b
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"cidr","value":"198.51.100.0/24","ttl":"1h"}`), nil); code != 201 {
		t.Fatalf("ban: %d", code)
	}
	select {
	case b := <-got:
		if b.Version == bl.Version || len(b.Entries) != 1 || b.Entries[0].Prefix.String() != "198.51.100.0/24" {
			t.Errorf("long poll result %+v", b)
		}
		if time.Since(start) > 2*time.Second {
			t.Error("long poll did not return promptly")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake up on the new ban")
	}
	// JA4 bans can't be enforced in the kernel and are not listed.
	e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ja4","value":"t13d1516h2_aaa_bbb"}`), nil)
	e.call("GET", "/v1/blocklist", "reader", nil, &bl)
	if len(bl.Entries) != 1 {
		t.Errorf("ja4 ban leaked into the kernel list: %+v", bl.Entries)
	}
	if code := e.call("DELETE", "/v1/blocklist?prefix=198.51.100.0/24", "reader", nil, nil); code != 403 {
		t.Errorf("read token may not unblock: %d", code)
	}
}

func jsonNum(v uint64) string { return strconv.FormatUint(v, 10) }

// A worker that shares the blocklist answers 503 until it read the shared
// list: an enforcer would take its own escalations alone for the
// cluster's and lift the others'.
func TestBlocklistWaitsForTheStore(t *testing.T) {
	e := setup(t)
	st := &flakyStore{down: true, m: map[string]string{}}
	e.a.Edge.Blocklist.Share(st)
	if code := e.call("GET", "/v1/blocklist", "reader", nil, nil); code != http.StatusServiceUnavailable {
		t.Errorf("before the store answered: %d", code)
	}
	if err := e.a.Edge.Blocklist.Exchange(); err == nil {
		t.Fatal("exchange with the store down")
	}
	st.down = false
	if err := e.a.Edge.Blocklist.Exchange(); err != nil {
		t.Fatal(err)
	}
	if code := e.call("GET", "/v1/blocklist", "reader", nil, nil); code != http.StatusOK {
		t.Errorf("after: %d", code)
	}
}

// flakyStore is a state.Store in memory that can be down.
type flakyStore struct {
	down bool
	m    map[string]string
	ver  int64
}

var errDown = errors.New("down")

func (s *flakyStore) Load() (map[string]string, int64, error) {
	if s.down {
		return nil, 0, errDown
	}
	return maps.Clone(s.m), s.ver, nil
}
func (s *flakyStore) Version() (int64, error) {
	if s.down {
		return 0, errDown
	}
	return s.ver, nil
}
func (s *flakyStore) Put(p ...string) error {
	if s.down {
		return errDown
	}
	for i := 0; i+1 < len(p); i += 2 {
		s.m[p[i]] = p[i+1]
	}
	s.ver = max(s.ver, 1<<40) + 1
	return nil
}
func (s *flakyStore) Delete(f ...string) error {
	if s.down {
		return errDown
	}
	for _, k := range f {
		delete(s.m, k)
	}
	s.ver = max(s.ver, 1<<40) + 1
	return nil
}
func (s *flakyStore) DeleteIf(p ...string) error {
	for i := 0; i+1 < len(p); i += 2 {
		if s.m[p[i]] == p[i+1] {
			if err := s.Delete(p[i]); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *flakyStore) IncrBy(string, int64) error { return nil }

// Regression: unblocking also clears the client's reputation, otherwise the
// next request is judged by the old penalty and escalated again.
func TestUnblockForgives(t *testing.T) {
	e := setup(t)
	ip := netip.MustParseAddr("203.0.113.66")
	e.a.Edge.Tracker.ObserveRequest(ip, "/", 1)
	e.a.Edge.Tracker.ObserveResponse(ip, 403, 500, 0, 0)
	e.a.Edge.Blocklist.Add(state.KernelPrefix(ip), time.Minute, "test")
	if code := e.call("DELETE", "/v1/blocklist?prefix=203.0.113.66/32", "admin", nil, nil); code != 204 {
		t.Fatalf("unblock: %d", code)
	}
	if st, _ := e.a.Edge.Tracker.Lookup(ip); st.Penalty != 0 {
		t.Errorf("penalty after unblock = %v", st.Penalty)
	}
	if e.a.Edge.Blocklist.Len() != 0 {
		t.Error("entry not removed")
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) lines() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// Every admin-token request leaves an audit record; read-only calls do not.
func TestAuditLog(t *testing.T) {
	e := setup(t)
	var buf syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	var ban state.Ban
	e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"203.0.113.9","ttl":"1h","reason":"abuse #42"}`), &ban)
	e.call("GET", "/v1/bans", "reader", nil, nil)
	e.call("DELETE", "/v1/bans/nope", "admin", nil, nil)
	e.call("POST", "/v1/bans", "reader", []byte(`{"kind":"ip","value":"203.0.113.10"}`), nil) // refused for its role: no change, but a record
	e.call("GET", "/v1/bans", "wrong", nil, nil)                                              // within the minute: counted, not logged

	recs := buf.lines()
	if len(recs) != 4 {
		t.Fatalf("want 4 audit records, got %d: %v", len(recs), recs)
	}
	if r := recs[2]; r["stream"] != "audit" || r["msg"] != "admin api: refused" || r["status"] != 403.0 ||
		r["role"] != "viewer" || r["needs"] != "operator" || r["action"] != "POST /v1/bans" {
		t.Errorf("role refusal record: %v", r)
	}
	if r := recs[3]; r["stream"] != "audit" || r["msg"] != "admin api: refused" || r["status"] != 401.0 || r["had_token"] != true {
		t.Errorf("refusal record: %v", r)
	}
	add, del := recs[0], recs[1]
	if add["stream"] != "audit" || add["action"] != "POST /v1/bans" || add["status"] != 201.0 ||
		add["value"] != "203.0.113.9" || add["reason"] != "abuse #42" || add["ban_id"] != ban.ID || add["remote"] == "" {
		t.Errorf("ban record: %v", add)
	}
	if del["action"] != "DELETE /v1/bans/{id}" || del["status"] != 404.0 || del["ban_id"] != "nope" || del["level"] != "WARN" {
		t.Errorf("unban record: %v", del)
	}
}

func TestStatsAll(t *testing.T) {
	e := setup(t)
	e.browse("/")
	// Without days kept, window=all is what the retention holds.
	var all stats.Report
	if code := e.call("GET", "/v1/stats?window=all", "reader", nil, &all); code != 200 || all.Totals["requests"] != 1 {
		t.Errorf("all: %d %v", code, all.Totals)
	}
	if err := e.a.Edge.Stats.OpenHistory("", nil); err != nil {
		t.Fatal(err)
	}
	e.browse("/")
	var days stats.Report
	if code := e.call("GET", "/v1/stats?window=all", "reader", nil, &days); code != 200 || days.Step != "24h0m0s" ||
		days.Totals["requests"] != 1 || days.HostRequests["127.0.0.1"] != 1 || len(days.Hosts) != 1 || days.Lifetime == nil {
		t.Errorf("all from days: %d %+v", code, days)
	}
	var one stats.Report
	if code := e.call("GET", "/v1/stats?window=all&host=127.0.0.1", "reader", nil, &one); code != 200 || one.Totals["requests"] != 1 {
		t.Errorf("one host, all days: %d %v", code, one.Totals)
	}
	if code := e.call("GET", "/v1/stats?window=all&host=other.example", "reader", nil, nil); code != 404 {
		t.Errorf("unknown host, all days: %d", code)
	}
}

func TestHostFilter(t *testing.T) {
	e := setup(t)
	for range 3 {
		e.browse("/")
	}
	var all stats.Report
	if code := e.call("GET", "/v1/stats", "reader", nil, &all); code != 200 || len(all.Hosts) != 1 || all.Hosts[0] != "127.0.0.1" {
		t.Fatalf("overall: %d hosts %v", code, all.Hosts)
	}
	if all.HostRequests["127.0.0.1"] != 3 {
		t.Errorf("host requests: %v", all.HostRequests)
	}
	var one stats.Report
	if code := e.call("GET", "/v1/stats?host=127.0.0.1", "reader", nil, &one); code != 200 || one.Host != "127.0.0.1" || one.Totals["requests"] != 3 {
		t.Fatalf("host: %d %q %v", code, one.Host, one.Totals)
	}
	if code := e.call("GET", "/v1/stats?host=other.example", "reader", nil, nil); code != 404 {
		t.Errorf("untracked host: %d", code)
	}
	var evs []events.Event
	e.call("GET", "/v1/events?host=127.0.0.1", "reader", nil, &evs)
	if len(evs) != 3 {
		t.Errorf("events for the host: %d", len(evs))
	}
	e.call("GET", "/v1/events?host=other.example", "reader", nil, &evs)
	if len(evs) != 0 {
		t.Errorf("events for another host: %d", len(evs))
	}

	// Text search covers the user agent, path and client, case-insensitively.
	for q, want := range map[string]int{"CHROME": 3, "127.0.0": 3, "%2Fadmin": 0, "nothing-like-this": 0} {
		e.call("GET", "/v1/events?q="+url.QueryEscape(q), "reader", nil, &evs)
		if len(evs) != want {
			t.Errorf("q=%q: %d events, want %d", q, len(evs), want)
		}
	}
}

// With dashboard.hosts, a request naming another host (DNS rebinding: a
// page on attacker.example whose name now points at the dashboard) is
// refused.
func TestDashboardHosts(t *testing.T) {
	e := setup(t)
	e.a.Config().Dashboard.Hosts = []string{"tempeh.example.com"}
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	for host, want := range map[string]int{"tempeh.example.com": 200, "TEMPEH.example.com:443": 200, "attacker.example": 421} {
		req, _ := http.NewRequest("GET", srv.URL+"/api/status", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", host, resp.StatusCode, want)
		}
	}
}

// The page editor reads the theme of a host and previews drafts, which go
// through the configuration's checks, in a frame only the dashboard may
// embed.
func TestDashboardPages(t *testing.T) {
	e := setup(t)
	th := &e.a.Config().Pages
	if err := yaml.Unmarshal([]byte("site_name: Example\nhosts: {\"*.example.com\": {site_name: Shop}}"), th); err != nil {
		t.Fatal(err)
	}
	if err := th.Prepare(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()

	var rep Pages
	resp, err := http.Get(srv.URL + "/api/pages?host=shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rep.Override != "*.example.com" || rep.Theme.SiteName != "Shop" || rep.Base.SiteName != "Example" || len(rep.Hosts) != 1 {
		t.Errorf("pages: %+v", rep)
	}

	preview := func(method, query string, form url.Values) (*http.Response, string) {
		t.Helper()
		var resp *http.Response
		var err error
		if method == "POST" {
			// As the dashboard's form posts it into its frame.
			req, _ := http.NewRequest("POST", srv.URL+"/api/pages/preview?"+query, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", srv.URL)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			resp, err = http.DefaultClient.Do(req)
		} else {
			resp, err = http.Get(srv.URL + "/api/pages/preview?" + query)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	resp, body := preview("GET", "host=shop.example.com&page=blocked&scheme=dark", nil)
	if csp := resp.Header.Get("Content-Security-Policy"); resp.StatusCode != 200 || !strings.Contains(csp, "frame-ancestors 'self'") ||
		strings.Contains(csp, "script-src") || !strings.Contains(body, "<span>Shop</span>") || !strings.Contains(body, "<h1>Request blocked</h1>") {
		t.Errorf("preview: %d %q\n%s", resp.StatusCode, csp, body)
	}
	if !slices.Contains(rep.Languages, "de") || !slices.Contains(rep.Languages, "en") {
		t.Errorf("languages: %v", rep.Languages)
	}
	if _, body := preview("GET", "page=blocked&lang=de", nil); !strings.Contains(body, `<html lang="de"`) || !strings.Contains(body, "<h1>Anfrage blockiert</h1>") {
		t.Errorf("German preview:\n%s", body)
	}
	if _, body := preview("GET", "page=error&status=503&lang=de", nil); !strings.Contains(body, "<h1>Seite nicht erreichbar</h1>") ||
		!strings.Contains(body, `<p class="status">503</p>`) {
		t.Errorf("error page preview:\n%s", body)
	}
	if _, body := preview("GET", "page=error&status=999", nil); !strings.Contains(body, "<h1>Page not found</h1>") {
		t.Errorf("error page preview with a bad status:\n%s", body)
	}
	if _, body := preview("POST", "lang=de", url.Values{"draft": {`{"translate": false}`}}); !strings.Contains(body, "<h1>Checking your browser</h1>") {
		t.Errorf("draft without translations:\n%s", body)
	}
	draft := `{"site_name": "<b>Draft</b>", "texts": {"title": "Hold on"}}`
	if resp, body := preview("POST", "", url.Values{"draft": {draft}}); resp.StatusCode != 200 ||
		!strings.Contains(body, "&lt;b&gt;Draft&lt;/b&gt;") || !strings.Contains(body, "<h1>Hold on</h1>") || strings.Contains(body, "<script") {
		t.Errorf("draft preview: %d\n%s", resp.StatusCode, body)
	}
	// The editor posts into a sandboxed frame: Origin is null, and only
	// the fetch metadata says it came from the page.
	sandboxed, _ := http.NewRequest("POST", srv.URL+"/api/pages/preview", strings.NewReader(url.Values{"draft": {draft}}.Encode()))
	sandboxed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sandboxed.Header.Set("Origin", "null")
	sandboxed.Header.Set("Sec-Fetch-Site", "same-origin")
	if resp, err := http.DefaultClient.Do(sandboxed); err != nil || resp.StatusCode != 200 {
		t.Errorf("the editor's own frame: %v %v", resp.StatusCode, err)
	}
	cross, _ := http.NewRequest("POST", srv.URL+"/api/pages/preview", strings.NewReader(url.Values{"draft": {draft}}.Encode()))
	cross.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cross.Header.Set("Origin", "null")
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, err := http.DefaultClient.Do(cross); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a sandboxed frame elsewhere: %v %v", resp.StatusCode, err)
	}
	// From another site, a draft is not even read.
	if resp, err := http.PostForm(srv.URL+"/api/pages/preview", url.Values{"draft": {draft}}); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a draft without this origin: %v %v", resp.StatusCode, err)
	}
	for _, bad := range []string{`{"logo": "/etc/passwd"}`, `{"light": {"accent": "red"}}`, `{"links": [{"text": "x", "url": "javascript:alert(1)"}]}`} {
		if resp, body := preview("POST", "", url.Values{"draft": {bad}}); resp.StatusCode != http.StatusUnprocessableEntity ||
			!strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'self'") {
			t.Errorf("draft %s: %d %s", bad, resp.StatusCode, body)
		}
	}
}

func TestSwarmBanListed(t *testing.T) {
	e := setup(t)
	e.browse("/")
	var sw Swarms
	if code := e.call("GET", "/v1/swarms", "reader", nil, &sw); code != 200 || len(sw.Swarms) != 1 || sw.Swarms[0].Ban != "" {
		t.Fatalf("swarms: %d %+v", code, sw)
	}
	s := sw.Swarms[0]
	var ban state.Ban
	body, _ := json.Marshal(BanRequest{Kind: "swarm", Value: s.ID + "@" + s.Host, TTL: "1h"})
	if code := e.call("POST", "/v1/bans", "admin", body, &ban); code != 201 {
		t.Fatalf("ban: %d", code)
	}
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"swarm","value":"not-a-swarm"}`), nil); code != 400 {
		t.Errorf("invalid swarm ban: %d", code)
	}
	e.call("GET", "/v1/swarms", "reader", nil, &sw)
	if len(sw.Swarms) != 1 || sw.Swarms[0].Ban != ban.ID {
		t.Fatalf("banned swarm not marked: %+v", sw.Swarms)
	}
}

// A decision as text, as tempeh ctl why prints it: for the dashboard's copy.
func TestEventTrace(t *testing.T) {
	e := setup(t)
	e.browse("/")
	var evs []events.Event
	e.call("GET", "/v1/events?limit=1", "reader", nil, &evs)
	if len(evs) != 1 {
		t.Fatal("no event")
	}
	req, _ := http.NewRequest("GET", e.admin.URL+"/v1/events/"+evs[0].Request.ID+"/trace", nil)
	req.Header.Set("Authorization", "Bearer reader")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		!strings.HasPrefix(string(b), "Request "+evs[0].Request.ID+" at ") || !strings.Contains(string(b), "\nDecision: ") {
		t.Fatalf("%d %s\n%s", resp.StatusCode, resp.Header.Get("Content-Type"), b)
	}
	if code := e.call("GET", "/v1/events/nope/trace", "reader", nil, nil); code != 404 {
		t.Errorf("unknown id: %d", code)
	}
}

// A ban made on an address takes its country from the address's latest
// decision when there is no GeoIP database, and the list says it.
func TestBanCountryFromDecision(t *testing.T) {
	e := setup(t)
	ev := event("1", "203.0.113.9", "/", 0, "block", 403)
	ev.Request.Client.Country = "NL"
	e.a.Edge.Events.Record(ev)
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"203.0.113.9","ttl":"1h"}`), nil); code != 201 {
		t.Fatalf("ban: %d", code)
	}
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"198.51.100.4","ttl":"1h"}`), nil); code != 201 {
		t.Fatalf("ban: %d", code)
	}
	var bans []state.Ban
	e.call("GET", "/v1/bans", "reader", nil, &bans)
	got := map[string]string{}
	for _, b := range bans {
		got[b.Value] = b.Country
	}
	if got["203.0.113.9"] != "NL" || got["198.51.100.4"] != "" {
		t.Errorf("countries: %v", got)
	}
}

// What the page asks for when it is drawn, the dashboard answers: a path
// that only the admin API has leaves a part of the page empty, and nothing
// says so.
func TestDashboardAnswersItsPage(t *testing.T) {
	e := setupWith(t, "dashboard: {actions: true, hosts: [localhost, 127.0.0.1]}\n")
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	js, err := os.ReadFile(filepath.Join("dashboard", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	for _, m := range regexp.MustCompile(`\bapi\("(api/[^"]*[^"/])"`).FindAllStringSubmatch(string(js), -1) {
		asked++
		resp, err := http.Get(srv.URL + "/" + m[1])
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound && string(b) == "404 page not found\n" {
			t.Errorf("no such path on the dashboard: %s", m[1])
		}
	}
	if asked < 30 {
		t.Fatalf("only %d paths found in app.js", asked)
	}
}

// What is only fetched while its page, or its part of the settings, is shown is
// fetched when that opens: else it stays empty until the next round.
func TestDashboardFetchesWhatOpens(t *testing.T) {
	js, err := os.ReadFile(filepath.Join("dashboard", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	opens := func(set, name string) string {
		m := regexp.MustCompile(`(?s)\n  function ` + set + `\(.*?\n  }\n`).FindString(string(js))
		for line := range strings.Lines(m) {
			if strings.Contains(line, name+` === "`) && strings.Contains(line, "refresh()") {
				return line
			}
		}
		t.Fatalf("%s does not refresh", set)
		return ""
	}
	pages, secs, found := opens("setPage", "page"), opens("setSec", "sec"), 0
	for _, m := range regexp.MustCompile(`(?m)^.*state\.page === "(\w+)"(?: && state\.sec === "(\w+)")?[^?\n]*\? api\(`).FindAllStringSubmatch(string(js), -1) {
		found++
		if !strings.Contains(pages, `page === "`+m[1]+`"`) {
			t.Errorf("the page %s does not fetch what it shows when it opens", m[1])
		}
		if m[2] != "" && !strings.Contains(secs, `sec === "`+m[2]+`"`) {
			t.Errorf("settings, %s: does not fetch what it shows when it opens", m[2])
		}
	}
	if found < 20 {
		t.Fatalf("only %d found in app.js", found)
	}
}
