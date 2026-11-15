package api

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// changeRoutes are the routes that may change something, as the source
// registers them: POST, PUT, PATCH and DELETE.
var changeRoutes = regexp.MustCompile(`HandleFunc\("((?:POST|PUT|PATCH|DELETE) [^"]+)"`)

// notChanges are POSTs that change nothing, and why.
var notChanges = map[string]string{
	"POST /api/rules/test":    "evaluates a rule or a pasted request without loading anything",
	"POST /api/pages/preview": "renders a draft of the pages",
	"POST /auth/logout":       "registered with OIDC only; audited where it is registered (auth.go)",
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
