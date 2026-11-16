package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/history"
)

// stubHistory answers searches with the decisions it holds, as a log
// system would, and says what it was asked.
type stubHistory struct {
	held []events.Event
	got  history.Query
	err  error
}

func (s *stubHistory) Name() string { return "graylog" }

func (s *stubHistory) Search(_ context.Context, q history.Query) (history.Page, error) {
	s.got = q
	var out []events.Event
	for _, ev := range s.held {
		if q.Keep == nil || q.Keep(&ev) {
			out = append(out, ev)
		}
	}
	return history.Page{Events: out, Cursor: "next"}, s.err
}

// GET /v1/events/history starts below the ring, takes the filters of
// /v1/events (the exact ones passed on, the whole one run on what comes
// back), and says where the next page starts; viewers may read it.
func TestEventHistory(t *testing.T) {
	e := setup(t)
	if code := e.call("GET", "/v1/events/history", "reader", nil, nil); code != http.StatusNotFound {
		t.Fatalf("without events.history: %d", code)
	}
	for _, p := range []string{"/a", "/b"} {
		req, _ := http.NewRequest("GET", e.front.URL+p, nil)
		req.Host = "shop.example.com"
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	ring := e.a.Edge.Events.Recent(10, nil)
	oldest := ring[len(ring)-1]

	old := time.Now().Add(-48 * time.Hour)
	st := &stubHistory{held: []events.Event{
		{Request: engine.Request{ID: "old1", Time: old, ClientIP: "203.0.113.7", Host: "shop.example.com", Path: "/x"}, Decision: engine.Decision{Action: engine.ActionBlock}, History: "graylog", Partial: true},
		{Request: engine.Request{ID: "old2", Time: old, ClientIP: "198.51.100.1", Host: "shop.example.com", Path: "/y"}, Decision: engine.Decision{Action: engine.ActionBlock}, History: "graylog", Partial: true},
	}}
	e.a.History = st
	var page HistoryPage
	if code := e.call("GET", "/v1/events/history?action=block&ip=203.0.113.7&limit=10", "reader", nil, &page); code != http.StatusOK {
		t.Fatalf("history: %d", code)
	}
	if page.Source != "graylog" || len(page.Events) != 1 || page.Events[0].Request.ID != "old1" || page.Cursor != "next" {
		t.Fatalf("page %+v", page)
	}
	if !st.got.Before.Equal(oldest.Request.Time) || len(st.got.Skip) == 0 ||
		st.got.Match != `(action:"block" AND client_ip:"203.0.113.7")` || st.got.Limit != 10 {
		t.Errorf("asked %+v", st.got)
	}
	e.call("GET", "/v1/events/history?cursor=abc&ip=203.0.113.0/24", "reader", nil, &page)
	if st.got.Cursor != "abc" || !st.got.Before.IsZero() || st.got.Match != "" {
		t.Errorf("a cursor goes on, a network is not matched in Graylog: %+v", st.got)
	}
	// The query: what Graylog holds as matched here goes to it, with the
	// parameters; the rest is left to the filter.
	st.held = append(st.held, events.Event{Request: engine.Request{ID: "old3", Time: old, ClientIP: "203.0.113.7", Host: "shop.example.com",
		Path: "/wp-login.php", Status: 404}, Decision: engine.Decision{Action: engine.ActionBlock}, History: "graylog", Partial: true})
	if code := e.call("GET", "/v1/events/history?status=4xx&q="+url.QueryEscape("wp-login AND country:(AT OR DE) OR -ua:x"), "reader", nil, &page); code != http.StatusOK {
		t.Fatalf("history with a query: %d", code)
	}
	if st.got.Match != `status:[400 TO 499]` {
		t.Errorf("a query with no field Graylog can take asked %q", st.got.Match)
	}
	e.call("GET", "/v1/events/history?q="+url.QueryEscape("+wp* +country:(at OR de) -status:200"), "reader", nil, &page)
	if st.got.Match != `((country:"AT" OR country:"DE") AND NOT status:200)` {
		t.Errorf("asked %q", st.got.Match)
	}
	// The other log systems get the same as conditions: the parameters'
	// and what the query requires.
	e.call("GET", "/v1/events/history?action=block&status=404&q="+url.QueryEscape("+wp* +country:(at OR de) -status:200"), "reader", nil, &page)
	if got, _ := json.Marshal(st.got.Conds); string(got) != `[{"Field":"action","Values":["block"],"Number":false,"Range":false,"Lo":0,"Hi":0,"IncLo":false,"IncHi":false},`+
		`{"Field":"status","Values":["404"],"Number":true,"Range":false,"Lo":0,"Hi":0,"IncLo":false,"IncHi":false},`+
		`{"Field":"country","Values":["AT","DE"],"Number":false,"Range":false,"Lo":0,"Hi":0,"IncLo":false,"IncHi":false}]` {
		t.Errorf("conditions %s", got)
	}
	if code := e.call("GET", "/v1/events/history?q="+url.QueryEscape("wp-login*"), "reader", nil, &page); code != http.StatusOK ||
		len(page.Events) != 1 || page.Events[0].Request.ID != "old3" {
		t.Errorf("the whole query runs on what comes back: %d %+v", code, page.Events)
	}
	// A value cannot add clauses or reach other apps' messages: it is one
	// phrase.
	e.call("GET", "/v1/events/history?q="+url.QueryEscape(`country:"x\" OR app:* OR \""`), "reader", nil, &page)
	if st.got.Match != `country:"X\" OR APP:* OR \""` {
		t.Errorf("a value is one phrase: %q", st.got.Match)
	}
	for _, bad := range []string{"status=nope", "q=" + url.QueryEscape("contry:AT"), "q=" + url.QueryEscape("(a")} {
		if code := e.call("GET", "/v1/events/history?"+bad, "reader", nil, nil); code != http.StatusBadRequest {
			t.Errorf("a bad filter, %s: %d", bad, code)
		}
	}
	var status Status
	e.call("GET", "/v1/status", "reader", nil, &status)
	if status.History != "graylog" {
		t.Errorf("status history %q", status.History)
	}
	st.held, st.err = nil, errSearch
	if code := e.call("GET", "/v1/events/history", "reader", nil, nil); code != http.StatusBadGateway {
		t.Errorf("a failing search: %d", code)
	}
	// The dashboard's route says why in a 200: a proxy in front of the
	// dashboard may put a page of its own in the place of a 502's body.
	rec := httptest.NewRecorder()
	e.a.eventHistory(rec, httptest.NewRequest("GET", "/api/events/history", nil))
	var dash HistoryPage
	json.Unmarshal(rec.Body.Bytes(), &dash)
	if rec.Code != http.StatusOK || dash.Error != "graylog: 500 boom" {
		t.Errorf("the dashboard's failing search: %d %+v", rec.Code, dash)
	}
	// Set and off (no token): the status says why.
	e.a.History, e.a.HistoryOff = nil, "events.history.token: env:… is empty"
	status = Status{}
	e.call("GET", "/v1/status", "reader", nil, &status)
	if status.History != "" || status.HistoryOff == "" {
		t.Errorf("status of an events.history that is off: %+v", status.HistoryOff)
	}
}

var errSearch = &searchErr{}

type searchErr struct{}

func (*searchErr) Error() string { return "graylog: 500 boom" }
