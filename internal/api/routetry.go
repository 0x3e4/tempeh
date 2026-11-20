package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/stats"
)

// The route tester: which of a host's routes a request takes, in effect
// now and with a draft; and of the recent requests for the host, which a
// draft would send elsewhere. Both pick as the edge does (edge.RouteTrier).

// TryRequest is a request to try, as pasted: the method, the path with its
// query, and headers and the client's address and country where rules
// read them.
type TryRequest struct {
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Headers  map[string]string `json:"headers,omitempty"`
	ClientIP string            `json:"client_ip,omitempty"`
	Country  string            `json:"country,omitempty"`
}

// RoutesTry is the body of POST api/routes/{host}/try.
type RoutesTry struct {
	Routes  RouteListDoc `json:"routes"`
	Request TryRequest   `json:"request"`
}

// RoutesTried says which route takes the request now and with the draft.
type RoutesTried struct {
	Now   *edge.RouteTrial `json:"now,omitempty"` // nil: the host has no routes now (the main upstream)
	Draft edge.RouteTrial  `json:"draft"`
}

// Moves is what a draft would change for the recent requests of the host
// (this worker's, in memory): how many it looked at, how many would go to
// another route, to none (404), or be refused as ambiguous, and some of
// them.
type Moves struct {
	Seen      int    `json:"seen"`
	Moved     int    `json:"moved"`
	ToNone    int    `json:"to_none"`
	Ambiguous int    `json:"ambiguous"`
	Errors    int    `json:"errors"` // conditions that failed on them
	Samples   []Move `json:"samples"`
}

// Move is one request a draft sends elsewhere.
type Move struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	From   string `json:"from"`
	To     string `json:"to"`
}

const (
	movesLooked  = 5000 // recent requests looked at
	movesSamples = 20
)

// draftList is a draft as config would have it, for trying: only what
// picks a route matters, and config.Load checks the rest at a plan.
func draftList(l RouteListDoc) config.RouteList {
	out := make(config.RouteList, len(l))
	for i, r := range l {
		path := r.Path
		if path != "" {
			if p, err := config.RoutePath(path); err == nil {
				path = p
			}
		}
		methods := make([]string, len(r.Methods))
		for j, m := range r.Methods {
			methods[j] = strings.ToUpper(strings.TrimSpace(m))
		}
		name := r.Name
		if name == "" {
			name = r.Backend
		}
		var up config.Upstreams
		for _, a := range r.Upstream {
			up = append(up, config.Address{URL: a.URL})
		}
		out[i] = config.Route{Name: name, Path: path, Methods: methods, When: strings.TrimSpace(r.When), Backend: r.Backend, Upstream: up}
	}
	return out
}

// trialName names where a trial sends a request, for people.
func trialName(t edge.RouteTrial) string {
	switch {
	case t.Ambiguous != "":
		return "refused (" + t.Ambiguous + " as sent or decoded)"
	case t.TooLarge != "":
		return "refused (too large for the condition of route " + t.TooLarge + ")"
	case t.Index < 0:
		return "no route (404)"
	case t.Name != "":
		return fmt.Sprintf("route %d (%s)", t.Index+1, t.Name)
	}
	return fmt.Sprintf("route %d", t.Index+1)
}

// sampleHost is a host the key covers: the host itself, or one below a
// *.domain (which does not cover the domain).
func sampleHost(key string) string {
	if d, ok := strings.CutPrefix(key, "*."); ok {
		return "www." + d
	}
	return key
}

func (a *API) tryRoutes(w http.ResponseWriter, r *http.Request) {
	host, ok := a.routesHost(w, r)
	if !ok {
		return
	}
	var req RoutesTry
	if !decodeBody(w, r, &req) {
		return
	}
	draft, err := edge.NewRouteTrier(draftList(req.Routes))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	q := req.Request
	method := strings.ToUpper(strings.TrimSpace(q.Method))
	if method == "" {
		method = http.MethodGet
	}
	path, query, _ := strings.Cut(strings.TrimSpace(q.Path), "?")
	if !strings.HasPrefix(path, "/") || len(path) > 8192 {
		writeErr(w, http.StatusBadRequest, "request: a path that starts with /")
		return
	}
	er := &engine.Request{Method: method, Scheme: "https", Host: sampleHost(host), Path: path, Query: query,
		ClientIP: q.ClientIP, Headers: map[string]string{}}
	for k, v := range q.Headers {
		er.Headers[strings.ToLower(strings.TrimSpace(k))] = v
	}
	er.Client.Country = strings.ToUpper(q.Country)
	out := RoutesTried{Draft: draft.Try(er)}
	// Now: as the edge picks for that host, a *.domain or a route added
	// here included.
	if list, _, ok := a.Edge.RouteListFor(er.Host); ok {
		if now, err := edge.NewRouteTrier(list); err == nil {
			t := now.Try(er)
			out.Now = &t
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// moves tries the recent requests the draft's key would take on the
// routes they take now and on the draft. A request has moved when it
// would reach another destination (a backend, or addresses), or none.
func (a *API) moves(host string, draft config.RouteList) *Moves {
	if a.Edge.Events == nil {
		return nil
	}
	next, err := edge.NewRouteTrier(draft)
	if err != nil {
		return nil
	}
	cfg := a.Config()
	added := a.Edge.Routes.Snapshot()
	known := func(k string) bool {
		if k == host {
			return true // the draft's key, there once it is saved
		}
		_, inFile := cfg.Routes[k]
		_, here := added[k]
		return inFile || here
	}
	type now struct {
		trier *edge.RouteTrier
		ok    bool
	}
	nows := map[string]now{} // by host: the routes it takes now
	m := &Moves{Samples: []Move{}}
	for _, ev := range a.Edge.Events.Recent(movesLooked, func(e *events.Event) bool {
		k, ok := edge.KeyFor(stats.Host(e.Request.Host), known)
		return ok && k == host
	}) {
		req := ev.Request
		h := stats.Host(req.Host)
		n, seen := nows[h]
		if !seen {
			if list, _, ok := a.Edge.RouteListFor(h); ok {
				n.trier, _ = edge.NewRouteTrier(list)
				n.ok = n.trier != nil
			}
			nows[h] = n
		}
		m.Seen++
		after := next.Try(&req)
		if len(after.Errors) > 0 {
			m.Errors++
		}
		from, beforeDest := "the main upstream", "main"
		if n.ok {
			before := n.trier.Try(&req)
			from, beforeDest = trialName(before), destOf(before)
		}
		if beforeDest == destOf(after) {
			continue
		}
		m.Moved++
		switch {
		case after.Ambiguous != "", after.TooLarge != "":
			m.Ambiguous++
		case after.Index < 0:
			m.ToNone++
		}
		if len(m.Samples) < movesSamples {
			m.Samples = append(m.Samples, Move{Method: req.Method, Path: req.Path, From: from, To: trialName(after)})
		}
	}
	return m
}

// destOf is where a trial sends a request, to compare: a backend or
// addresses, none (404), or refused.
func destOf(t edge.RouteTrial) string {
	switch {
	case t.Ambiguous != "", t.TooLarge != "":
		return "refused"
	case t.Index < 0:
		return "none"
	}
	return t.Dest
}
