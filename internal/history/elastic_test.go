package history

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/search"
)

// fakeIndex answers POST /{index}/_search as OpenSearch and Elasticsearch
// do for the searches tempeh sends: the documents the bool filter takes
// (range on the time field in epoch_millis, match, should, range, exists),
// newest first by a date field (milliseconds) with the sort value in
// nanoseconds, from and size.
type fakeIndex struct {
	mu       sync.Mutex
	index    string
	docs     []map[string]any // newest first; "@timestamp" in milliseconds
	failed   int              // shards that fail
	lastBody map[string]any
	header   http.Header
	requests int
}

func (f *fakeIndex) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	f.header = r.Header.Clone()
	if r.Method != http.MethodPost || r.URL.Path != "/"+f.index+"/_search" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, `{"error":"bad request shape"}`, http.StatusBadRequest)
		return
	}
	data, _ := io.ReadAll(r.Body)
	var body struct {
		Size, From int
		Sort       []map[string]map[string]string
		Query      struct {
			Bool struct {
				Filter []map[string]any
			}
		}
	}
	json.Unmarshal(data, &f.lastBody)
	if err := json.Unmarshal(data, &body); err != nil || len(body.Sort) != 1 || body.Sort[0]["@timestamp"]["order"] != "desc" ||
		body.Sort[0]["@timestamp"]["numeric_type"] != "date_nanos" {
		http.Error(w, `{"error":"unexpected search"}`, http.StatusBadRequest)
		return
	}
	var hits []map[string]any
	for _, d := range f.docs {
		ok := true
		for _, c := range body.Query.Bool.Filter {
			ok = ok && esHolds(d, c)
		}
		if ok {
			hits = append(hits, d)
		}
	}
	hits = hits[min(body.From, len(hits)):]
	hits = hits[:min(body.Size, len(hits))]
	var out []map[string]any
	for _, d := range hits {
		t, _ := time.Parse(time.RFC3339Nano, d["@timestamp"].(string))
		out = append(out, map[string]any{"_index": f.index, "_id": d["request_id"], "_source": d, "sort": []int64{t.UnixMilli() * 1e6}})
	}
	shards := map[string]any{"total": 3, "successful": 3 - f.failed, "failed": f.failed}
	if f.failed > 0 {
		shards["failures"] = []any{map[string]any{"reason": map[string]any{"type": "x", "reason": "node left"}}}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"took": 1, "timed_out": false, "_shards": shards, "hits": map[string]any{"hits": out}})
}

// esHolds is one query clause on a document, as the index would match it
// with keyword and number fields.
func esHolds(d map[string]any, c map[string]any) bool {
	num := func(v any) float64 {
		switch v := v.(type) {
		case float64:
			return v
		case int:
			return float64(v)
		}
		var f float64
		fmt.Sscan(fmt.Sprint(v), &f)
		return f
	}
	for kind, arg := range c {
		a := arg.(map[string]any)
		switch kind {
		case "match":
			for f, m := range a {
				if fmt.Sprint(d[f]) != m.(map[string]any)["query"] {
					return false
				}
			}
		case "exists":
			return d[a["field"].(string)] != nil
		case "range":
			for f, rv := range a {
				r := rv.(map[string]any)
				v := num(d[f])
				if f == "@timestamp" {
					t, _ := time.Parse(time.RFC3339Nano, d[f].(string))
					v = float64(t.UnixMilli())
				}
				for op, bound := range r {
					b := num(bound)
					switch {
					case op == "gte" && v < b, op == "gt" && v <= b, op == "lte" && v > b, op == "lt" && v >= b:
						return false
					}
				}
			}
		case "bool":
			for _, s := range a["should"].([]any) {
				if esHolds(d, s.(map[string]any)) {
					return true
				}
			}
			return false
		}
	}
	return true
}

// esShipped is a decision as a JSON lines output sends it, as the index
// holds it (a pipeline setting @timestamp from time).
func esShipped(i int, at time.Time, action string) map[string]any {
	return map[string]any{"@timestamp": at.UTC().Format("2006-01-02T15:04:05.000Z"), "time": at.UTC().Format(time.RFC3339Nano),
		"stream": "events", "request_id": fmt.Sprintf("r%04d", i), "client_ip": "203.0.113.7", "method": "GET",
		"http_host": "shop.example.com", "path": fmt.Sprintf("/p%d", i), "status": float64(403), "action": action,
		"score": float64(10 * (i % 10)), "rules": []any{"sensitive-files", "scanner"}, "country": "AT", "asn": float64(64500)}
}

func newElastic(t *testing.T, f *fakeIndex, now time.Time, o events.HistoryOptions) *Elastic {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if o.From == "" {
		o.From = "opensearch"
	}
	o.URL, o.Index, o.Timeout, o.TLSVerify, o.MaxAge = srv.URL, f.index, 5*time.Second, config.TLSVerifyFull, 30*24*time.Hour
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	e := s.(*Elastic)
	e.now = func() time.Time { return now }
	return e
}

// Paging back reads every decision once, newest first, across batches and
// milliseconds several decisions share, and the index narrows the search
// by the conditions.
func TestElasticPagesBack(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	f := &fakeIndex{index: "logs-tempeh"}
	for i := range 900 {
		action := []string{"block", "allow"}[i%2]
		f.docs = append(f.docs, esShipped(i, now.Add(-time.Duration(i/6+1)*time.Millisecond), action))
	}
	f.docs = append(f.docs, map[string]any{"@timestamp": now.Add(-time.Hour).Format(time.RFC3339Nano), "stream": "app", "msg": "started"})
	e := newElastic(t, f, now, events.HistoryOptions{})
	p, err := search.Parse("action:block AND score:>=50")
	if err != nil {
		t.Fatal(err)
	}
	seen, pages := map[string]bool{}, 0
	q := Query{Before: now, Limit: 40, Conds: p.Musts(), Keep: p.Match}
	var last time.Time
	for {
		page, err := e.Search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, ev := range page.Events {
			if seen[ev.Request.ID] {
				t.Fatalf("%s twice", ev.Request.ID)
			}
			if !last.IsZero() && ev.Request.Time.After(last) {
				t.Fatalf("not newest first at %s", ev.Request.ID)
			}
			if ev.Decision.Action != engine.ActionBlock || ev.Decision.Score < 50 || ev.History != "opensearch" {
				t.Fatalf("decision %+v", ev)
			}
			seen[ev.Request.ID], last = true, ev.Request.Time
		}
		if page.Cursor == "" {
			break
		}
		if pages > 20 {
			t.Fatal("paging does not end")
		}
		q.Cursor = page.Cursor
	}
	// Of every ten, the sixth and the eighth block with a score of 50 or more.
	if len(seen) != 900/10*2 {
		t.Fatalf("read %d of %d", len(seen), 900/10*2)
	}
	filter, _ := json.Marshal(f.lastBody["query"])
	for _, want := range []string{`"match":{"action":{"lenient":true,"operator":"and","query":"block"}}`, `"range":{"score":{"gte":50}}`,
		`"match":{"stream"`, `"format":"epoch_millis"`} {
		if !strings.Contains(string(filter), want) {
			t.Errorf("query lacks %s: %s", want, filter)
		}
	}
}

// The index holds milliseconds, the ring nanoseconds: a decision in the
// ring's millisecond but after its oldest is the ring's, not shown again.
func TestElasticBelowTheRing(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	ms := now.Add(-time.Second)
	f := &fakeIndex{index: "logs"}
	for i, at := range []time.Time{ms.Add(700 * time.Microsecond), ms.Add(500 * time.Microsecond), ms.Add(200 * time.Microsecond), ms.Add(-time.Millisecond)} {
		d := esShipped(i, at, "block")
		full, _ := json.Marshal(events.Event{Request: engine.Request{ID: d["request_id"].(string), Time: at}})
		d["full_message"] = string(full)
		f.docs = append(f.docs, d)
	}
	e := newElastic(t, f, now, events.HistoryOptions{})
	p, err := e.Search(context.Background(), Query{Before: ms.Add(500 * time.Microsecond), Skip: []string{"r0001"}, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, ev := range p.Events {
		ids = append(ids, ev.Request.ID)
	}
	if !slices.Equal(ids, []string{"r0002", "r0003"}) || p.Cursor != "" {
		t.Fatalf("page %v, cursor %q", ids, p.Cursor)
	}
}

// Signing in: a user with its password, else an API key (Elasticsearch)
// or a bearer token (OpenSearch). Failed shards fail the search: what they
// hold would be skipped.
func TestElasticAuthAndFailures(t *testing.T) {
	now := time.Now()
	f := &fakeIndex{index: "logs-*"}
	t.Setenv("TEST_ES_SECRET", "s3")
	for _, c := range []struct {
		o    events.HistoryOptions
		want string
	}{
		{events.HistoryOptions{From: "elasticsearch", User: "tempeh", Token: "env:TEST_ES_SECRET"}, "Basic dGVtcGVoOnMz"},
		{events.HistoryOptions{From: "elasticsearch", Token: "env:TEST_ES_SECRET"}, "ApiKey s3"},
		{events.HistoryOptions{From: "opensearch", Token: "env:TEST_ES_SECRET"}, "Bearer s3"},
		{events.HistoryOptions{From: "opensearch"}, ""},
	} {
		e := newElastic(t, f, now, c.o)
		if _, err := e.Search(context.Background(), Query{Before: now, Limit: 5}); err != nil {
			t.Fatal(err)
		}
		if got := f.header.Get("Authorization"); got != c.want {
			t.Errorf("%s: %q, want %q", c.o.From, got, c.want)
		}
	}
	f.failed = 1
	e := newElastic(t, f, now, events.HistoryOptions{From: "elasticsearch"})
	if _, err := e.Search(context.Background(), Query{Before: now, Limit: 5}); err == nil ||
		err.Error() != "elasticsearch: 1 of 3 shards failed: node left" {
		t.Errorf("err %v", err)
	}
}
