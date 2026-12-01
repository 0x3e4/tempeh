package api

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/history"
	"github.com/0x3e4/tempeh/internal/search"
)

// maxSearches bounds the history searches running at once: each asks the
// log system for up to a thousand decisions.
const maxSearches = 2

// HistoryPage is the answer of GET /v1/events/history.
type HistoryPage struct {
	Source string         `json:"source"`
	Events []events.Event `json:"events"`
	// Cursor goes on to older decisions (?cursor=); "" when there are none.
	Cursor string `json:"cursor,omitempty"`
	// Error says why the search failed, on the dashboard's route: a proxy
	// in front of the dashboard may put a page of its own in the place of
	// a 502's body, and the reason is what helps.
	Error string `json:"error,omitempty"`
}

// eventHistory pages back through the decisions older than the ring, in
// the log system events.history names, with the filters of /v1/events:
// ?cursor= from the page before, or none to start below the ring.
func (a *API) eventHistory(w http.ResponseWriter, r *http.Request) {
	if a.History == nil {
		writeErr(w, http.StatusNotFound, "events.history is not set: decisions older than the ring are not read back")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	held, err := a.asHeld(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	now := time.Now() // what the filter's and the window's times count from
	filter, err := eventFilterAt(held, now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if a.searching.Add(1) > maxSearches {
		a.searching.Add(-1)
		w.Header().Set("Retry-After", "2")
		writeErr(w, http.StatusTooManyRequests, "searches already running; try again")
		return
	}
	defer a.searching.Add(-1)
	match, conds, from, until := narrow(held, now)
	query := history.Query{Cursor: q.Get("cursor"), Limit: limit, Keep: filter, Match: match, Conds: conds, From: from, Until: until}
	if query.Cursor == "" {
		query.Before, query.Skip = a.ringFloor()
	}
	page, err := a.History.Search(r.Context(), query)
	if err != nil && len(page.Events) == 0 {
		if a.Log != nil && r.Context().Err() == nil {
			a.Log.Warn("older decisions not read back", "from", a.History.Name(), "err", err)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") { // the dashboard's
			writeJSON(w, http.StatusOK, HistoryPage{Source: a.History.Name(), Events: []events.Event{}, Error: err.Error()})
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if page.Events == nil {
		page.Events = []events.Event{}
	}
	writeJSON(w, http.StatusOK, HistoryPage{Source: a.History.Name(), Events: page.Events, Cursor: page.Cursor})
}

// ringFloor is where the history starts: the oldest decision in the ring
// (now when it is empty), and those at that moment, which it shows.
func (a *API) ringFloor() (time.Time, []string) {
	var oldest time.Time
	var at []string
	a.Edge.Events.Each(func(e *events.Event) {
		switch t := e.Request.Time; {
		case oldest.IsZero() || t.Before(oldest):
			oldest, at = t, []string{e.Request.ID}
		case t.Equal(oldest):
			at = append(at, e.Request.ID)
		}
	})
	if oldest.IsZero() {
		oldest = time.Now()
	}
	return oldest, at
}

// narrow is what the log system can match itself of the filters, as the
// events hold them (asHeld): action=, status=, ip=, country= and asn=, and
// of the query what package search says, in Graylog's query syntax
// (search.Query.Graylog) and as conditions for the others
// (search.Query.Musts), and the time every decision they take is in, from
// time= and the query's required timestamp: (search.Query.Window). Each
// finds every decision the filters take, so the whole filter can run on
// what comes back. now and tz= are as the filter read them.
func narrow(q url.Values, now time.Time) (match string, conds []search.Cond, from, until time.Time) {
	loc, err := zone(q.Get("tz"))
	if err != nil {
		loc = time.UTC // the filter refused it already
	}
	if v := q.Get("time"); v != "" {
		if p, err := search.ParseTime(v, now, loc); err == nil {
			from, until = p.Window()
		}
	}
	var params []string
	for _, f := range [][2]string{{"action", "action"}, {"status", "status"}, {"ip", "client_ip"}, {"country", "country"}, {"asn", "asn"}} {
		if v := q.Get(f[0]); v != "" && !(f[0] == "action" && v == "shadow") {
			params = append(params, "+"+f[1]+":"+search.Quote(v))
		}
	}
	var parts []string
	for _, s := range []string{strings.Join(params, " "), q.Get("q")} {
		if p, err := search.ParseIn(s, now, loc); err == nil {
			if m := p.Graylog(); m != "" {
				parts = append(parts, m)
			}
			conds = append(conds, p.Musts()...)
			f, u := p.Window()
			from, until = search.Intersect(from, until, f, u)
		}
	}
	return strings.Join(parts, " AND "), conds, from, until
}
