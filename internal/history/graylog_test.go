package history

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// fakeGraylog answers POST /api/search/messages as Graylog does: the
// messages in the absolute time range that the query's action picks, newest
// first, from and size, as schema and datarows.
type fakeGraylog struct {
	mu       sync.Mutex
	msgs     []map[string]any // newest first
	requests int
	lastBody map[string]any
	lastAuth [2]string
}

func (f *fakeGraylog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	user, pass, _ := r.BasicAuth()
	f.lastAuth = [2]string{user, pass}
	if r.Method != http.MethodPost || r.URL.Path != "/api/search/messages" || r.Header.Get("X-Requested-By") == "" ||
		r.Header.Get("Accept") != "application/json" {
		http.Error(w, "bad request shape", http.StatusBadRequest)
		return
	}
	if user != "the-token" || pass != "token" {
		http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	var body struct {
		Query     string            `json:"query"`
		Fields    []string          `json:"fields"`
		From      int               `json:"from"`
		Size      int               `json:"size"`
		Timerange map[string]string `json:"timerange"`
		SortOrder string            `json:"sort_order"`
	}
	data, _ := io.ReadAll(r.Body)
	json.Unmarshal(data, &f.lastBody)
	json.Unmarshal(data, &body)
	from, _ := time.Parse(time.RFC3339Nano, body.Timerange["from"])
	to, _ := time.Parse(time.RFC3339Nano, body.Timerange["to"])
	if body.Timerange["type"] != "absolute" || body.SortOrder != "desc" || !strings.HasPrefix(body.Query, "app:tempeh AND stream:events") {
		http.Error(w, "unexpected search", http.StatusBadRequest)
		return
	}
	action := ""
	if _, a, ok := strings.Cut(body.Query, `action:"`); ok {
		action, _, _ = strings.Cut(a, `"`)
	}
	var hits []map[string]any
	for _, m := range f.msgs {
		t, _ := time.Parse(time.RFC3339Nano, m["timestamp"].(string))
		if t.Before(from) || t.After(to) || action != "" && m["action"] != action {
			continue
		}
		hits = append(hits, m)
	}
	if body.From < len(hits) {
		hits = hits[body.From:]
	} else {
		hits = nil
	}
	if len(hits) > body.Size {
		hits = hits[:body.Size]
	}
	res := map[string]any{"schema": []map[string]string{}, "datarows": [][]any{}, "metadata": map[string]any{}}
	var schema []map[string]string
	for _, k := range body.Fields {
		schema = append(schema, map[string]string{"column_type": "field", "type": "unknown", "field": k, "name": "field: " + k})
	}
	var rows [][]any
	for _, m := range hits {
		row := make([]any, len(body.Fields))
		for i, k := range body.Fields {
			row[i] = m[k]
		}
		rows = append(rows, row)
	}
	res["schema"], res["datarows"] = schema, rows
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}

// shipped is a decision as a GELF output sends it, as Graylog stores it.
func shipped(i int, at time.Time, action string) map[string]any {
	return map[string]any{"timestamp": at.UTC().Format("2006-01-02T15:04:05.000Z"), "request_id": fmt.Sprintf("r%04d", i),
		"client_ip": "203.0.113.7", "method": "GET", "http_host": "shop.example.com", "path": fmt.Sprintf("/p%d", i),
		"status": float64(403), "action": action, "score": float64(90), "reason": "matched", "rules": "sensitive-files,scanner",
		"category": "scanner", "country": "AT", "asn": float64(64500), "user_agent": "curl/8"}
}

func newTestSource(t *testing.T, f *fakeGraylog, now time.Time) *Graylog {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	t.Setenv("TEST_GRAYLOG_TOKEN", "the-token")
	s, err := New(events.HistoryOptions{From: "graylog", URL: srv.URL + "/", Token: "env:TEST_GRAYLOG_TOKEN",
		MaxAge: 30 * 24 * time.Hour, Timeout: 5 * time.Second, TLSVerify: config.TLSVerifyFull})
	if err != nil {
		t.Fatal(err)
	}
	g := s.(*Graylog)
	g.now = func() time.Time { return now }
	return g
}

// Paging back reads every decision once, in order, across Graylog's
// batches and moments that several decisions share, until none is older.
func TestGraylogPagesBack(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeGraylog{}
	for i := range 450 {
		// three decisions per millisecond: cursors have to skip within one
		f.msgs = append(f.msgs, shipped(i, now.Add(-time.Duration(i/3+1)*time.Millisecond), "block"))
	}
	g := newTestSource(t, f, now)
	seen, pages := map[string]bool{}, 0
	q := Query{Before: now, Limit: 70}
	var last time.Time
	for {
		p, err := g.Search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, ev := range p.Events {
			if seen[ev.Request.ID] {
				t.Fatalf("%s twice", ev.Request.ID)
			}
			if !last.IsZero() && ev.Request.Time.After(last) {
				t.Fatalf("not newest first at %s", ev.Request.ID)
			}
			seen[ev.Request.ID], last = true, ev.Request.Time
		}
		if p.Cursor == "" {
			break
		}
		if pages > 20 {
			t.Fatal("paging does not end")
		}
		q = Query{Cursor: p.Cursor, Limit: 70}
	}
	if len(seen) != 450 {
		t.Fatalf("read %d of 450", len(seen))
	}
}

// The first page starts below the ring: older than its oldest decision,
// without those at that very moment it holds. Graylog filters the action
// itself; the whole filter runs on what comes back.
func TestGraylogFiltersAndStartsBelowTheRing(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeGraylog{}
	for i := range 40 {
		action := "block"
		if i%2 == 1 {
			action = "allow"
		}
		f.msgs = append(f.msgs, shipped(i, now.Add(-time.Duration(i/2)*time.Second), action))
	}
	g := newTestSource(t, f, now)
	keep := func(e *events.Event) bool { return e.Request.Path != "/p4" }
	p, err := g.Search(context.Background(), Query{Before: now.Add(-time.Second), Skip: []string{"r0002"}, Limit: 5,
		Match: `action:"block"`, Keep: keep})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, ev := range p.Events {
		ids = append(ids, ev.Request.ID)
	}
	if strings.Join(ids, ",") != "r0006,r0008,r0010,r0012,r0014" || p.Cursor == "" {
		t.Fatalf("page %v, cursor %q", ids, p.Cursor)
	}
	if q, _ := f.lastBody["query"].(string); q != `app:tempeh AND stream:events AND (action:"block")` {
		t.Errorf("query %q", q)
	}
	p, _ = g.Search(context.Background(), Query{Cursor: p.Cursor, Limit: 5, Match: `action:"block"`, Keep: keep})
	if len(p.Events) != 5 || p.Events[0].Request.ID != "r0016" {
		t.Fatalf("next page: %+v", p.Events)
	}
}

// A decision comes back whole from full_message (include_event), else from
// the fields, marked partial; both link to Graylog.
func TestGraylogDecisions(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeGraylog{}
	whole := events.Event{Request: engine.Request{ID: "full1", Time: now.Add(-time.Minute), ClientIP: "198.51.100.4", Host: "shop.example.com"},
		Decision: engine.Decision{Action: engine.ActionBlock, Score: 95, Matches: []engine.Match{{Rule: "sqli", Score: 95, Title: "SQL injection"}}}}
	data, _ := json.Marshal(whole)
	m := shipped(1, whole.Request.Time, "block")
	m["request_id"], m["full_message"] = "full1", string(data)
	f.msgs = append(f.msgs, m, shipped(2, now.Add(-2*time.Minute), "block"))
	g := newTestSource(t, f, now)
	p, err := g.Search(context.Background(), Query{Before: now, Limit: 10})
	if err != nil || len(p.Events) != 2 {
		t.Fatalf("%v %+v", err, p)
	}
	a, b := p.Events[0], p.Events[1]
	if a.Partial || a.History != "graylog" || len(a.Decision.Matches) != 1 || a.Decision.Matches[0].Title != "SQL injection" || a.Request.ClientIP != "198.51.100.4" {
		t.Errorf("whole decision: %+v", a)
	}
	if !b.Partial || b.Request.Status != 403 || b.Decision.Score != 90 || len(b.Decision.Matches) != 2 || b.Request.Client.Country != "AT" ||
		b.Request.Client.ASN != 64500 || b.Request.Headers["user-agent"] != "curl/8" || b.Decision.ShadowAction != engine.ActionBlock {
		t.Errorf("partial decision: %+v", b)
	}
	if !strings.HasPrefix(b.Link, g.base.String()+"/search?") || !strings.Contains(b.Link, "r0002") {
		t.Errorf("link %q", b.Link)
	}
	if f.lastAuth != [2]string{"the-token", "token"} {
		t.Errorf("auth %v", f.lastAuth)
	}
}

// A token Graylog refuses says what to fix, and no error names the token.
func TestGraylogErrors(t *testing.T) {
	now := time.Now()
	f := &fakeGraylog{}
	g := newTestSource(t, f, now)
	g.token = "wrong-secret"
	_, err := g.Search(context.Background(), Query{Before: now, Limit: 5})
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong-secret") {
		t.Fatalf("err %v", err)
	}
	if _, err := g.Search(context.Background(), Query{Cursor: "not a cursor", Limit: 5}); err == nil {
		t.Error("a bad cursor was taken")
	}
	t.Setenv("EMPTY_TOKEN", "")
	if _, err := New(events.HistoryOptions{From: "graylog", URL: "https://graylog", Token: "env:EMPTY_TOKEN"}); err == nil {
		t.Error("an empty token was taken")
	}
}

// tls_verify off reaches a Graylog with a certificate of its own (https://graylog
// on a container network); full refuses it.
func TestGraylogTLSVerify(t *testing.T) {
	now := time.Now()
	srv := httptest.NewTLSServer(&fakeGraylog{})
	defer srv.Close()
	t.Setenv("TEST_GRAYLOG_TOKEN", "the-token")
	for verify, ok := range map[string]bool{config.TLSVerifyFull: false, config.TLSVerifyOff: true} {
		s, err := New(events.HistoryOptions{From: "graylog", URL: srv.URL, Token: "env:TEST_GRAYLOG_TOKEN", MaxAge: time.Hour,
			Timeout: 5 * time.Second, TLSVerify: verify})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Search(context.Background(), Query{Before: now, Limit: 5})
		if (err == nil) != ok {
			t.Errorf("tls_verify %s: %v", verify, err)
		}
	}
}

// A millisecond holding more decisions than a cursor can carry ids of is
// paged through by offset: each once, and paging ends.
func TestGraylogOneMomentHoldsMany(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeGraylog{}
	for i := range 1250 {
		f.msgs = append(f.msgs, shipped(i, now.Add(-time.Second), "block"))
	}
	for i := range 30 {
		f.msgs = append(f.msgs, shipped(2000+i, now.Add(-time.Minute-time.Duration(i)*time.Millisecond), "block"))
	}
	g := newTestSource(t, f, now)
	seen := map[string]bool{}
	q := Query{Before: now, Limit: 70}
	for pages := 0; ; pages++ {
		p, err := g.Search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range p.Events {
			if seen[ev.Request.ID] {
				t.Fatalf("%s twice", ev.Request.ID)
			}
			seen[ev.Request.ID] = true
		}
		if p.Cursor == "" {
			break
		}
		if pages > 100 {
			t.Fatal("paging does not end")
		}
		q = Query{Cursor: p.Cursor, Limit: 70}
	}
	if len(seen) != 1280 {
		t.Fatalf("read %d of 1280", len(seen))
	}
}

// A window (From, Until) is the only time the search asks Graylog for: it
// reads the decisions in it, From's in and Until's out, and none past it.
// One that starts after the ring's oldest asks nothing at all.
func TestGraylogWindow(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeGraylog{}
	for i := range 40 {
		f.msgs = append(f.msgs, shipped(i, now.Add(-time.Duration(i)*time.Second), "block"))
	}
	g := newTestSource(t, f, now)
	from, until := now.Add(-20*time.Second), now.Add(-10*time.Second)
	// Keep takes the window by the decision's own time, as the API's filter
	// does; the one at the window's end is read (a log system may have
	// rounded an earlier time up to it) and left to Keep.
	atEnd := false
	keep := func(e *events.Event) bool {
		if e.Request.ID == "r0010" {
			atEnd = true
		}
		return !e.Request.Time.Before(from) && e.Request.Time.Before(until)
	}
	p, err := g.Search(context.Background(), Query{Before: now, Limit: 50, From: from, Until: until, Keep: keep})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, ev := range p.Events {
		ids = append(ids, ev.Request.ID)
	}
	if strings.Join(ids, ",") != "r0011,r0012,r0013,r0014,r0015,r0016,r0017,r0018,r0019,r0020" || p.Cursor != "" || !atEnd {
		t.Errorf("window read %v, cursor %q", ids, p.Cursor)
	}
	tr, _ := f.lastBody["timerange"].(map[string]any)
	if tr["from"] != "2026-11-16T11:59:39.999Z" || tr["to"] != "2026-11-16T11:59:50.001Z" {
		t.Errorf("asked for %v", tr)
	}
	// Paging on keeps to the window.
	p, _ = g.Search(context.Background(), Query{Before: now, Limit: 4, From: from, Until: until, Keep: keep})
	p, _ = g.Search(context.Background(), Query{Cursor: p.Cursor, Limit: 50, From: from, Until: until, Keep: keep})
	if len(p.Events) != 6 || p.Events[0].Request.ID != "r0015" || p.Events[5].Request.ID != "r0020" || p.Cursor != "" {
		t.Errorf("the next page: %d %v", len(p.Events), p.Cursor)
	}
	asked := f.requests
	for _, q := range []Query{
		{Before: now.Add(-30 * time.Second), Limit: 5, From: now.Add(-10 * time.Second)},             // starts after the ring's oldest
		{Before: now, Limit: 5, From: now.Add(-10 * time.Second), Until: now.Add(-20 * time.Second)}, // ends before it starts
		{Before: now, Limit: 5, Until: now.Add(-31 * 24 * time.Hour)},                                // ends past max_age
	} {
		if p, err := g.Search(context.Background(), q); err != nil || len(p.Events) != 0 || p.Cursor != "" {
			t.Errorf("an empty window found %d, %v", len(p.Events), err)
		}
	}
	if f.requests != asked {
		t.Errorf("empty windows asked Graylog %d times", f.requests-asked)
	}
}
