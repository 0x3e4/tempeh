package api

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/pattern"
	"github.com/0x3e4/tempeh/internal/stats"
)

// Anomalies is GET /v1/anomalies: how far tempeh learned each host's
// normal traffic, and where traffic left it (internal/learn).
type Anomalies struct {
	Learning map[string]learn.Learning `json:"learning"` // by host; "" every host
	Open     []learn.Anomaly           `json:"open"`
	Ended    []learn.Anomaly           `json:"ended"`
}

func (a *API) listAnomalies(w http.ResponseWriter, _ *http.Request) {
	l := a.Edge.Learn
	out := Anomalies{Learning: map[string]learn.Learning{}, Open: []learn.Anomaly{}, Ended: []learn.Anomaly{}}
	if l != nil {
		out.Learning[""] = l.Learned("")
		for _, h := range l.Hosts() {
			out.Learning[h] = l.Learned(h)
		}
		out.Open, out.Ended = l.Anomalies()
		if out.Open == nil {
			out.Open = []learn.Anomaly{}
		}
		if out.Ended == nil {
			out.Ended = []learn.Anomaly{}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// AnomalyDetail is GET /v1/anomalies/{id}: the anomaly, its metric minute
// by minute around it, and what the decisions in memory of its time say of
// who and what it was.
type AnomalyDetail struct {
	learn.Anomaly
	Points   []AnomalyPoint `json:"points"`
	Evidence Evidence       `json:"evidence"`
	// Suggestions are rules that would stop its requests on its host and hit
	// no good one in memory (patterns.go).
	Suggestions []pattern.Suggestion `json:"suggestions"`
}

// AnomalyPoint is the metric in one minute.
type AnomalyPoint struct {
	At    time.Time `json:"at"`
	Value float64   `json:"value"`
}

// Evidence is what the decisions in memory of an anomaly's time say:
// how many there were, how many tempeh blocked, and the most frequent
// values of each kind, those the host's good traffic never brought marked.
type Evidence struct {
	Decisions int                       `json:"decisions"`
	Blocked   int                       `json:"blocked"`
	Top       map[string][]EvidenceItem `json:"top"`
}

// EvidenceItem is a value and how many decisions had it.
type EvidenceItem struct {
	Value string `json:"value"`
	Count int    `json:"count"`
	New   bool   `json:"new,omitempty"`
}

// evidenceTop is how many values of each kind the evidence lists.
const evidenceTop = 8

func (a *API) getAnomaly(w http.ResponseWriter, r *http.Request) {
	l := a.Edge.Learn
	if l == nil {
		writeErr(w, http.StatusNotFound, "no such anomaly")
		return
	}
	an, ok := l.Anomaly(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such anomaly (they are kept for a week)")
		return
	}
	out := AnomalyDetail{Anomaly: an, Points: []AnomalyPoint{}}
	last := an.Last
	if an.End.IsZero() {
		last = time.Now()
	}
	// Every minute from a quarter of an hour before to one after, of those
	// still kept: a minute without requests is a 0, as it is for the
	// anomaly (a drop to nothing has no minutes).
	kept := map[int64]learn.Minute{}
	for _, m := range l.Recent(an.Host, learn.Minutes) {
		kept[m.At.Unix()/60] = m
	}
	now := time.Now().Unix() / 60
	from := max(an.Start.Add(-15*time.Minute).Unix()/60, now-learn.Minutes+1)
	to := min(last.Add(15*time.Minute).Unix()/60, now-1)
	for m := from; m <= to; m++ {
		var c learn.Counts
		if k, ok := kept[m]; ok {
			c = k.All
			if an.Route != "" {
				c = k.Routes[an.Route]
			}
		}
		out.Points = append(out.Points, AnomalyPoint{At: time.Unix(m*60, 0).UTC(), Value: learn.MetricOf(&c, an.Metric)})
	}
	out.Evidence = a.evidence(an, last)
	out.Suggestions = a.anomalySuggestions(an, last)
	writeJSON(w, http.StatusOK, out)
}

// evidence reads the decisions in memory of the anomaly's time.
func (a *API) evidence(an learn.Anomaly, last time.Time) Evidence {
	ev := Evidence{Top: map[string][]EvidenceItem{}}
	if a.Edge.Events == nil {
		return ev
	}
	from, to := an.Start, last.Add(time.Minute)
	counts := map[string]map[string]int{}
	count := func(kind, v string) {
		if v == "" {
			return
		}
		if counts[kind] == nil {
			counts[kind] = map[string]int{}
		}
		if len(counts[kind]) < 10000 || counts[kind][v] > 0 { // bounded: the top is all it shows
			counts[kind][v]++
		}
	}
	a.Edge.Events.Each(func(e *events.Event) {
		req := &e.Request
		if req.Time.Before(from) || !req.Time.Before(to) {
			return
		}
		if an.Host != "" && stats.Host(req.Host) != an.Host {
			return
		}
		path := engine.NormalizePath(req.Path)
		if an.Route != "" && cost.Template(path) != an.Route {
			return
		}
		ev.Decisions++
		if e.Decision.Action != engine.ActionAllow || e.Ban != "" {
			ev.Blocked++
		}
		s := edge.LearnSample(e)
		count(learn.Country, s.Country)
		count(learn.Network, edge.NetworkName(&req.Client))
		count(learn.JA4, s.JA4)
		count(learn.UAFamily, s.UAFamily)
		count("path", stats.PathKey(path))
		count("client", req.ClientIP)
		count("action", string(e.Decision.Action))
	})
	for kind, m := range counts {
		items := make([]EvidenceItem, 0, len(m))
		for v, n := range m {
			item := EvidenceItem{Value: v, Count: n}
			switch kind {
			case learn.Country, learn.JA4, learn.UAFamily:
				item.New = !a.Edge.Learn.Known(an.Host, kind, v)
			case learn.Network:
				item.New = !a.Edge.Learn.Known(an.Host, kind, asnOf(v))
			}
			items = append(items, item)
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Count != items[j].Count {
				return items[i].Count > items[j].Count
			}
			return items[i].Value < items[j].Value
		})
		ev.Top[kind] = items[:min(len(items), evidenceTop)]
	}
	return ev
}

// asnOf is "AS24940" of a network's name, "AS24940 Hetzner Online GmbH".
func asnOf(name string) string {
	if i := strings.IndexByte(name, ' '); i > 0 {
		return name[:i]
	}
	return name
}
