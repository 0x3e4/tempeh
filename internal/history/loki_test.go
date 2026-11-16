package history

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/search"
)

// fakeLoki answers GET /loki/api/v1/query_range as Loki does: the lines in
// [start, end) that the selector's action picks, newest first up to limit
// across the streams, each stream (one per action, as the loki output
// labels them) newest first.
type fakeLoki struct {
	mu       sync.Mutex
	lines    []lokiLine // newest first
	requests []map[string]string
	header   http.Header
}

type lokiLine struct {
	ns     int64
	action string
	line   string
}

func (f *fakeLoki) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	f.requests = append(f.requests, map[string]string{"query": q.Get("query"), "start": q.Get("start"), "end": q.Get("end")})
	f.header = r.Header.Clone()
	if r.Method != http.MethodGet || r.URL.Path != "/loki/api/v1/query_range" || q.Get("direction") != "backward" {
		http.Error(w, "bad request shape", http.StatusBadRequest)
		return
	}
	start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
	end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if time.Duration(end-start) > 721*time.Hour {
		http.Error(w, "the query time range exceeds the limit (query length: 2000h, limit: 721h)", http.StatusBadRequest)
		return
	}
	query := q.Get("query")
	if !strings.Contains(query, `app="tempeh"`) || !strings.Contains(query, `stream="events"`) {
		http.Error(w, "unexpected selector", http.StatusBadRequest)
		return
	}
	action := ""
	if _, a, ok := strings.Cut(query, `action="`); ok {
		action, _, _ = strings.Cut(a, `"`)
	}
	streams := map[string][][2]string{}
	var order []string
	n := 0
	for _, l := range f.lines {
		if l.ns < start || l.ns >= end || action != "" && l.action != action {
			continue
		}
		if n == limit {
			break
		}
		n++
		if _, ok := streams[l.action]; !ok {
			order = append(order, l.action)
		}
		streams[l.action] = append(streams[l.action], [2]string{strconv.FormatInt(l.ns, 10), l.line})
	}
	var result []map[string]any
	for _, a := range order {
		result = append(result, map[string]any{"stream": map[string]string{"app": "tempeh", "stream": "events", "action": a},
			"values": streams[a]})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": "success",
		"data": map[string]any{"resultType": "streams", "result": result, "stats": map[string]any{}}})
}

// lokiShipped is a decision as the loki output writes its line.
func lokiShipped(i int, at time.Time, action string) lokiLine {
	data, _ := json.Marshal(map[string]any{"time": at.UTC().Format(time.RFC3339Nano), "stream": "events", "level": "warning",
		"msg": "block GET shop.example.com/p", "request_id": fmt.Sprintf("r%04d", i), "client_ip": "203.0.113.7", "method": "GET",
		"http_host": "shop.example.com", "path": fmt.Sprintf("/p%d", i), "status": 403, "action": action, "score": 90,
		"rules": []string{"sensitive-files", "scanner"}, "country": "AT", "asn": 64500})
	return lokiLine{ns: at.UnixNano(), action: action, line: string(data)}
}

func newLoki(t *testing.T, f *fakeLoki, now time.Time, o events.HistoryOptions) *Loki {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	o.From, o.URL, o.Timeout, o.TLSVerify = "loki", srv.URL, 5*time.Second, config.TLSVerifyFull
	if o.MaxAge == 0 {
		o.MaxAge = 30 * 24 * time.Hour
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	l := s.(*Loki)
	l.now = func() time.Time { return now }
	return l
}

// Paging back reads every decision once, newest first, across Loki's
// batches, its streams (one per action) and moments several decisions
// share.
func TestLokiPagesBack(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeLoki{}
	for i := range 450 {
		action := []string{"block", "challenge"}[i%2]
		f.lines = append(f.lines, lokiShipped(i, now.Add(-time.Duration(i/3+1)*time.Millisecond), action))
	}
	l := newLoki(t, f, now, events.HistoryOptions{})
	seen, pages := map[string]bool{}, 0
	q := Query{Before: now, Limit: 70}
	var last time.Time
	for {
		p, err := l.Search(context.Background(), q)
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
			if ev.History != "loki" || !ev.Partial || ev.Request.Status != 403 || len(ev.Decision.Matches) != 2 {
				t.Fatalf("decision %+v", ev)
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

// Loki refuses a range longer than max_query_length: a search goes back a
// window at a time, as far as max_age.
func TestLokiWindows(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeLoki{}
	for i, ago := range []time.Duration{time.Hour, 50 * 24 * time.Hour, 80 * 24 * time.Hour, 100 * 24 * time.Hour} {
		f.lines = append(f.lines, lokiShipped(i, now.Add(-ago), "block"))
	}
	l := newLoki(t, f, now, events.HistoryOptions{MaxAge: 90 * 24 * time.Hour})
	p, err := l.Search(context.Background(), Query{Before: now, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, ev := range p.Events {
		ids = append(ids, ev.Request.ID)
	}
	if strings.Join(ids, ",") != "r0000,r0001,r0002" || p.Cursor != "" || len(f.requests) != 3 {
		t.Fatalf("page %v, cursor %q, %d requests", ids, p.Cursor, len(f.requests))
	}
}

// The query picks tempeh's streams by their labels (the action among
// them, Loki's index) and filters the other fields Loki can compare; a
// field a static label names too is left to tempeh's filter.
func TestLokiLogQL(t *testing.T) {
	l := &Loki{labels: map[string]string{"env": "prod", "country": "xx"}}
	for query, want := range map[string]string{
		"": `{app="tempeh",country="xx",env="prod",stream="events"}`,
		`action:(BLOCK OR tarpit) AND status:>=400 AND country:at AND score:90 AND ip:203.0.113.7 AND sqli`: `{action=~"block|tarpit",app="tempeh",country="xx",env="prod",stream="events"}` +
			` | json status="status", score="score", client_ip="client_ip" | __error__="" | status>=400 | score==90 | client_ip="203.0.113.7"`,
		`action:block AND NOT status:200 AND asn:[64500 TO 64511} AND shadow_action:"a\"b"`: `{action="block",app="tempeh",country="xx",env="prod",stream="events"}` +
			` | json asn="asn", shadow_action="shadow_action" | __error__="" | asn>=64500 and asn<64511 | shadow_action="a\"b"`,
		// Negative numbers as they are, -0 as 0 (Loki reads "-0" as a duration).
		`score:[-5.5 TO -0] AND score:<-1`: `{app="tempeh",country="xx",env="prod",stream="events"}` +
			` | json score="score" | __error__="" | score>=-5.5 and score<=0 | score<-1`,
	} {
		p, err := search.Parse(query)
		if err != nil {
			t.Fatal(err)
		}
		if got := l.LogQL(p.Musts()); got != want {
			t.Errorf("%s:\n got %s\nwant %s", query, got, want)
		}
	}
}

// Signing in: a user with its password, else a bearer token; the tenant
// in X-Scope-OrgID. Credentials Loki refuses say what to fix.
func TestLokiAuth(t *testing.T) {
	now := time.Now()
	f := &fakeLoki{}
	t.Setenv("TEST_LOKI_PW", "pw")
	l := newLoki(t, f, now, events.HistoryOptions{User: "tempeh", Token: "env:TEST_LOKI_PW", Tenant: "team-a"})
	if _, err := l.Search(context.Background(), Query{Before: now, Limit: 5}); err != nil {
		t.Fatal(err)
	}
	if f.header.Get("Authorization") != "Basic dGVtcGVoOnB3" || f.header.Get("X-Scope-OrgID") != "team-a" {
		t.Errorf("headers %v", f.header)
	}
	l = newLoki(t, f, now, events.HistoryOptions{Token: "env:TEST_LOKI_PW"})
	l.Search(context.Background(), Query{Before: now, Limit: 5})
	if f.header.Get("Authorization") != "Bearer pw" || f.header.Get("X-Scope-OrgID") != "" {
		t.Errorf("headers %v", f.header)
	}
	l = newLoki(t, f, now, events.HistoryOptions{})
	l.Search(context.Background(), Query{Before: now, Limit: 5})
	if f.header.Get("Authorization") != "" {
		t.Errorf("headers %v", f.header)
	}
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no org id", http.StatusUnauthorized)
	}))
	defer denied.Close()
	l.base.Host = strings.TrimPrefix(denied.URL, "http://")
	if _, err := l.Search(context.Background(), Query{Before: now, Limit: 5}); err == nil || !strings.Contains(err.Error(), "loki: 401") {
		t.Errorf("err %v", err)
	}
}

// A line that does not read (cut at Loki's max_line_size, another app's)
// is passed over, and the rest of the window still read.
func TestLokiLineThatDoesNotRead(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeLoki{}
	for i := range 400 {
		l := lokiShipped(i, now.Add(-time.Duration(i+1)*time.Second), "block")
		if i%50 == 5 {
			l.line = l.line[:40] // cut
		}
		f.lines = append(f.lines, l)
	}
	l := newLoki(t, f, now, events.HistoryOptions{})
	seen := map[string]bool{}
	q := Query{Before: now, Limit: 100}
	for pages := 0; ; pages++ {
		p, err := l.Search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range p.Events {
			seen[ev.Request.ID] = true
		}
		if p.Cursor == "" {
			break
		}
		if pages > 20 {
			t.Fatal("paging does not end")
		}
		q = Query{Cursor: p.Cursor, Limit: 100}
	}
	if len(seen) != 392 {
		t.Fatalf("read %d of 392", len(seen))
	}
}
