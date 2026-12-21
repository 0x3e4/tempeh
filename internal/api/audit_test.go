package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/privacy"
)

// changeRoutes are the routes that may change something, as the source
// registers them: POST, PUT, PATCH and DELETE.
var changeRoutes = regexp.MustCompile(`HandleFunc\("((?:POST|PUT|PATCH|DELETE) [^"]+)"`)

// notChanges are POSTs that change nothing, and why.
var notChanges = map[string]string{
	"POST /api/rules/test":                 "evaluates a rule or a pasted request without loading anything",
	"POST /api/rules/{id}/exceptions/test": "says what an exception would take of the decisions in memory, adds nothing",
	"POST /v1/rules/{id}/exceptions/test":  "the same through the admin API",
	"POST /api/pages/preview":              "renders a draft of the pages",
	"POST /api/routes/{host}/plan":         "says what saving a host's routes would do, writes nothing",
	"POST /api/routes/{host}/try":          "says which route a pasted request takes, writes nothing",
	"POST /api/backends/{name}/plan":       "says what saving a backend would do, writes nothing",
	"POST /api/thresholds/preview":         "says what other thresholds would have decided over the decisions in memory, changes nothing",
	"POST /v1/thresholds/preview":          "the same through the admin API",
	"POST /api/robots/preview":             "says what a host's robots.txt would be with the lines given, writes nothing",
	"POST /v1/robots/preview":              "the same through the admin API",
	"POST /auth/logout":                    "registered with OIDC only; audited where it is registered (auth.go)",
	"POST /auth/login":                     "starts a sign-in with the name asked for, as GET does without it; the sign-in itself is logged when it ends",
}

// Every route that may change something, in the admin API and on the
// dashboard, leaves an audit record naming it, whatever the answer: a
// route added without one fails here.
func TestEveryChangeAudited(t *testing.T) {
	e := setup(t)
	var buf syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	dash := dashboardActions(t, e)

	var patterns []string
	for _, f := range []string{"api.go", "actions.go", "dashboard.go", "auth.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range changeRoutes.FindAllStringSubmatch(string(src), -1) {
			patterns = append(patterns, m[1])
		}
	}
	if len(patterns) < 40 {
		t.Fatalf("found only %d routes that change something: the source moved?", len(patterns))
	}
	fill := strings.NewReplacer("{ip}", "203.0.113.77", "{host}", "shop.example.com", "{name}", "shop.example.com",
		"{category}", "tool", "{id}", "nope")
	for _, p := range patterns {
		if _, ok := notChanges[p]; ok {
			continue
		}
		method, path, _ := strings.Cut(p, " ")
		before := len(buf.lines())
		if strings.HasPrefix(path, "/v1/") {
			e.call(method, fill.Replace(path), "admin", []byte(`{}`), nil)
		} else {
			dash.do(method, fill.Replace(path), `{}`, nil)
		}
		found := false
		for _, r := range buf.lines()[before:] {
			if r["stream"] == "audit" && r["action"] == p {
				found = true
			}
		}
		if !found {
			t.Errorf("%s left no audit record", p)
		}
	}
}

// The audit record names the client behind a proxy in trusted_proxies, and
// the proxy beside it; a peer not trusted cannot say who it is, and the
// addresses follow privacy.addresses.
func TestAuditNamesTheClient(t *testing.T) {
	record := func(e *env, xff ...string) map[string]any {
		t.Helper()
		var buf syncBuffer
		e.a.Log = slog.New(slog.NewJSONHandler(&buf, nil))
		h := e.a.audited(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		req := httptest.NewRequest("POST", "/v1/x", nil) // from 192.0.2.1:1234
		req.Pattern = "POST /v1/x"
		for _, v := range xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		h(httptest.NewRecorder(), req)
		recs := buf.lines()
		if len(recs) != 1 {
			t.Fatalf("records: %v", recs)
		}
		return recs[0]
	}
	check := func(name string, rec map[string]any, remote, peer string) {
		t.Helper()
		got, _ := rec["peer"].(string)
		if rec["remote"] != remote || got != peer {
			t.Errorf("%s: remote %v, peer %v; want %q, %q", name, rec["remote"], rec["peer"], remote, peer)
		}
	}

	plain := setup(t)
	check("no trusted proxies", record(plain, "198.51.100.7"), "192.0.2.1", "")

	e := setupWith(t, "trusted_proxies: [192.0.2.0/24]\n")
	check("no header", record(e), "192.0.2.1", "")
	check("a trusted proxy", record(e, "198.51.100.7"), "198.51.100.7", "192.0.2.1")
	check("read from the right", record(e, "203.0.113.9, 198.51.100.7"), "198.51.100.7", "192.0.2.1")
	check("several lines", record(e, "203.0.113.9", "198.51.100.7, 192.0.2.8"), "198.51.100.7", "192.0.2.1")
	check("not an address", record(e, "unknown"), "192.0.2.1", "")

	e.a.Edge.Privacy, _ = privacy.New(nil)
	rec := record(e, "198.51.100.7")
	check("pseudonymized", rec, e.a.Edge.Privacy.Of("198.51.100.7"), e.a.Edge.Privacy.Of("192.0.2.1"))
	if line := fmt.Sprint(rec); strings.Contains(line, "198.51.100.7") || strings.Contains(line, "192.0.2.1") {
		t.Errorf("an address in the pseudonymized record: %s", line)
	}
}

// A change that panics half way still leaves its record, with the panic.
func TestAuditSurvivesPanic(t *testing.T) {
	e := setup(t)
	var buf syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	h := e.a.audited(func(http.ResponseWriter, *http.Request) { panic("half way") })
	req := httptest.NewRequest("POST", "/v1/x", nil)
	req.Pattern = "POST /v1/x"
	func() {
		defer func() { _ = recover() }()
		h(httptest.NewRecorder(), req)
	}()
	recs := buf.lines()
	if len(recs) != 1 || recs[0]["status"] != 500.0 || recs[0]["panic"] != "half way" || recs[0]["action"] != "POST /v1/x" {
		t.Fatalf("records: %v", recs)
	}
}

// An MCP act runs as a request made in process (inProcess): its audit
// record names the client the call itself came from, also when a CDN
// names it in its client_header.
func TestAuditInProcessNamesTheClient(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "fy")
	os.WriteFile(secret, []byte("0123456789abcdef0123456789abcdef\n"), 0o600)
	e := setupWith(t, "trusted_proxies: [192.0.2.0/24, fastly]\n"+
		"proxy_proof: {fastly: {header: X-Fastly-Proof, secret_file: "+secret+", client_header: X-Client-Address}}\n")
	var buf syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	r := httptest.NewRequest("POST", "/mcp", nil) // from 192.0.2.1:1234
	r.Header.Set("X-Forwarded-For", "151.101.0.1")
	r.Header.Set("X-Fastly-Proof", "0123456789abcdef0123456789abcdef")
	r.Header.Set("X-Client-Address", "203.0.113.7")
	if got := e.a.mcpAddr(r); got.String() != "203.0.113.7" {
		t.Fatalf("the call itself: %s", got)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/x", e.a.audited(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	if code, _, err := e.a.inProcess(&toolCall{r: r}, "POST", "/api/x", nil, mux); err != nil || code != http.StatusNoContent {
		t.Fatalf("%d %v", code, err)
	}
	recs := buf.lines()
	if len(recs) != 1 || recs[0]["remote"] != "203.0.113.7" {
		t.Fatalf("records: %v", recs)
	}
}
