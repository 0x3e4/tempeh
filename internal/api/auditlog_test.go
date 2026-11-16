package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/config"
)

// withAudit gives the API an audit file its records go to, as run.go does.
func withAudit(t *testing.T, e *env) {
	t.Helper()
	o := audit.Options{Path: filepath.Join(e.dir, "audit.jsonl"), MaxSizeMB: 1}
	l, err := audit.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	e.a.Log = slog.New(audit.Handler(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}), l))
	e.a.Audit = &audit.Reader{Opt: o}
}

// GET /v1/audit: what was changed through the API and the dashboard, by
// whom, and what was refused; admins only.
func TestAuditRead(t *testing.T) {
	e := setup(t)
	if code := e.call("GET", "/v1/audit", "admin", nil, nil); code != http.StatusNotFound {
		t.Errorf("without an audit file: %d", code)
	}
	withAudit(t, e)
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"203.0.113.7","ttl":"1h"}`), nil); code != http.StatusCreated {
		t.Fatalf("ban: %d", code)
	}
	e.call("POST", "/v1/bans", "nope", []byte(`{}`), nil) // refused: no such token
	c := dashboardActions(t, e)
	if code, body := c.do("POST", "/api/bans", `{"kind":"ip","value":"198.51.100.4","ttl":"1h"}`, nil); code != http.StatusCreated {
		t.Fatalf("a ban on the dashboard: %d %s", code, body)
	}

	var p audit.Page
	if code := e.call("GET", "/v1/audit?since=1h", "admin", nil, &p); code != http.StatusOK || p.Total != 3 || len(p.Entries) != 3 {
		t.Fatalf("%d %+v", code, p)
	}
	byUser, refused, byToken := p.Entries[0], p.Entries[1], p.Entries[2]
	if byUser.Actor != "bob" || byUser.ActorType != audit.ActorUser || byUser.Action != "POST /api/bans" || byUser.Fields["value"] != "198.51.100.4" {
		t.Errorf("the dashboard's ban: %+v", byUser)
	}
	if refused.Kind != audit.KindRefused || refused.Outcome != audit.OutcomeDenied || refused.ActorType != audit.ActorAnonymous {
		t.Errorf("the refusal: %+v", refused)
	}
	if byToken.Actor != "admin token" || byToken.Kind != audit.KindChange || byToken.Status != 201 || byToken.Fields["value"] != "203.0.113.7" {
		t.Errorf("the API's ban: %+v", byToken)
	}
	if code := e.call("GET", "/v1/audit?kind=change&actor=bob", "admin", nil, &p); code != 200 || p.Total != 1 || p.Kinds[audit.KindChange] != 1 {
		t.Errorf("filtered: %d %+v", code, p)
	}
	if code := e.call("GET", "/v1/audit", "reader", nil, nil); code != http.StatusForbidden {
		t.Errorf("a viewer's token: %d", code)
	}
	for _, q := range []string{"since=yesterday", "since=-1h", "until=soon", "kind=nope", "offset=20000", "q=" + strings.Repeat("x", 300)} {
		if code := e.call("GET", "/v1/audit?"+q, "admin", nil, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}

	// The dashboard's page is for admins, whether or not it may change
	// things.
	var info struct{ Audit bool }
	read := func(user string) int {
		as := func(r *http.Request) { r.Header.Set("X-authentik-username", user) }
		code, body := c.do("GET", "/api/audit?since=7d", "", as)
		var page audit.Page
		if code == http.StatusOK && (json.Unmarshal([]byte(body), &page) != nil || !slices.Contains(page.Actors, "bob")) {
			t.Errorf("%s reads: %s", user, body)
		}
		_, body = c.do("GET", "/api/actions", "", as)
		info.Audit = false
		json.Unmarshal([]byte(body), &info)
		return code
	}
	cfg := e.a.Config()
	cfg.Dashboard.Roles = config.Roles{Admin: []string{"alice"}, Operator: []string{"bob"}}
	if code := read("bob"); code != http.StatusForbidden || info.Audit {
		t.Errorf("an operator: %d %v", code, info)
	}
	cfg.Dashboard.Actions = false
	if code := read("alice"); code != http.StatusOK || !info.Audit {
		t.Errorf("an admin of a dashboard that changes nothing: %d %v", code, info)
	}
}

func TestSince(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	for s, want := range map[string]time.Time{
		"":                     {},
		"1h":                   now.Add(-time.Hour),
		"7d":                   now.AddDate(0, 0, -7),
		"2026-11-01T00:00:00Z": time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
	} {
		if got, err := since(s, now); err != nil || !got.Equal(want) {
			t.Errorf("%q: %v %v, want %v", s, got, err, want)
		}
	}
	for _, s := range []string{"0h", "-1h", "0d", "9999d", "soon"} {
		if _, err := since(s, now); err == nil {
			t.Errorf("%q passed", s)
		}
	}
}
