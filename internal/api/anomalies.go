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
	"github.com/0x3e4/tempeh/internal/stats"
)

// Anomalies is GET /v1/anomalies: how far tempeh learned each host's
// normal traffic, and where traffic left it (internal/learn).
type Anomalies struct {
	Learning map[string]learn.Learning `json:"learning"` // by host; "" every host
	Open     []AnomalyItem             `json:"open"`
	Ended    []AnomalyItem             `json:"ended"`
	// Added are the loaded rules that were suggested (their id starts with
	// pattern-), by id: the page holds the suggestions of the details it
	// opened against them on every refresh, without reading them again.
	Added map[string]RuleNow `json:"added"`
}

// AnomalyItem is an anomaly with the rules made from it, and for an open
// one how its metric went of late and how much of its requests tempeh
// stops now.
type AnomalyItem struct {
	learn.Anomaly
	// Rules are the loaded rules added from its suggestions: they carry the
	// tag anomaly:<id>.
	Rules []RuleNow `json:"rules,omitempty"`
	// Spark is its metric in each of the last sparkMinutes closed minutes,
	// oldest first, 0 for a minute without requests.
	Spark     []float64 `json:"spark,omitempty"`
	SparkFrom time.Time `json:"spark_from,omitzero"` // the minute of Spark's first
	// Stopped is the share of its series' requests tempeh stopped in the
	// last stoppedMinutes closed minutes; absent without requests then.
	Stopped *float64 `json:"stopped,omitempty"`
}

const (
	sparkMinutes   = 60
	stoppedMinutes = 5
)

// anomalyTag marks a rule made from anomaly id.
func anomalyTag(id string) string { return "anomaly:" + id }

func (a *API) listAnomalies(w http.ResponseWriter, _ *http.Request) {
	l := a.Edge.Learn
	out := Anomalies{Learning: map[string]learn.Learning{}, Open: []AnomalyItem{}, Ended: []AnomalyItem{}, Added: map[string]RuleNow{}}
	for id, r := range a.loadedRules() {
		if strings.HasPrefix(id, "pattern-") {
			out.Added[id] = r
		}
	}
	if l == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.Learning[""] = l.Learned("")
	for _, h := range l.Hosts() {
		out.Learning[h] = l.Learned(h)
	}
	open, ended := l.Anomalies()
	made := a.rulesByAnomaly()
	now := time.Now().Unix() / 60
	recent := map[string]map[int64]learn.Minute{} // by host: read once for its anomalies
	for _, an := range open {
		item := AnomalyItem{Anomaly: an, Rules: made[an.ID]}
		if an.Covered { // not shown: nothing to draw
			out.Open = append(out.Open, item)
			continue
		}
		kept, ok := recent[an.Host]
		if !ok {
			kept = minutesOf(l, an.Host)
			recent[an.Host] = kept
		}
		item.Spark, item.Stopped = sparkOf(kept, now, an)
		item.SparkFrom = time.Unix((now-sparkMinutes)*60, 0).UTC()
		out.Open = append(out.Open, item)
	}
	for _, an := range ended {
		out.Ended = append(out.Ended, AnomalyItem{Anomaly: an, Rules: made[an.ID]})
	}
	writeJSON(w, http.StatusOK, out)
}

// sparkOf is an anomaly's metric in each of the sparkMinutes closed
// minutes before minute now, and the share of its series' requests tempeh
// stopped in the last stoppedMinutes of them (nil without requests).
func sparkOf(kept map[int64]learn.Minute, now int64, an learn.Anomaly) ([]float64, *float64) {
	spark := make([]float64, 0, sparkMinutes)
	var req, stopped float64
	for m := now - sparkMinutes; m < now; m++ {
		c := seriesCounts(kept, m, an.Route)
		spark = append(spark, learn.MetricOf(&c, an.Metric))
		if m >= now-stoppedMinutes {
			req += float64(c.Requests)
			stopped += float64(c.Blocked)
		}
	}
	if req == 0 {
		return spark, nil
	}
	share := stopped / req
	return spark, &share
}

// minutesOf is a host's kept minutes, by minute since the epoch.
func minutesOf(l *learn.Learner, host string) map[int64]learn.Minute {
	kept := map[int64]learn.Minute{}
	for _, m := range l.Recent(host, learn.Minutes) {
		kept[m.At.Unix()/60] = m
	}
	return kept
}

// seriesCounts is a minute's counts of a host ("" route) or of one of its
// routes; zero for a minute without requests.
func seriesCounts(kept map[int64]learn.Minute, minute int64, route string) learn.Counts {
	k, ok := kept[minute]
	if !ok {
		return learn.Counts{}
	}
	if route != "" {
		return k.Routes[route]
	}
	return k.All
}

// RuleNow is a loaded rule as it stands now: what a suggestion or an
// anomaly links to.
type RuleNow struct {
	ID     string        `json:"id"`
	Title  string        `json:"title,omitempty"`
	Mode   engine.Mode   `json:"mode"`
	Action engine.Action `json:"action"`
	Hits   uint64        `json:"hits"` // every worker's, since it was added
}

// loadedRules are the loaded rules by id.
func (a *API) loadedRules() map[string]RuleNow {
	out := map[string]RuleNow{}
	for _, st := range a.Edge.Engine.Rules().Stats() {
		out[st.ID] = RuleNow{ID: st.ID, Title: st.Title, Mode: st.Mode, Action: st.Action, Hits: a.RuleHits.Total(st.ID, st.Hits)}
	}
	return out
}

// rulesByAnomaly are the loaded rules made from anomalies, by the
// anomaly's id.
func (a *API) rulesByAnomaly() map[string][]RuleNow {
	out := map[string][]RuleNow{}
	for _, st := range a.Edge.Engine.Rules().Stats() {
		for _, t := range st.Tags {
			if id, ok := strings.CutPrefix(t, "anomaly:"); ok && id != "" {
				out[id] = append(out[id], RuleNow{ID: st.ID, Title: st.Title, Mode: st.Mode, Action: st.Action, Hits: a.RuleHits.Total(st.ID, st.Hits)})
			}
		}
	}
	return out
}

// AnomalyDetail is GET /v1/anomalies/{id}: the anomaly, its metric minute
// by minute around it, and what the decisions in memory of its time say of
// who and what it was.
type AnomalyDetail struct {
	learn.Anomaly
	Rules    []RuleNow      `json:"rules,omitempty"` // made from it (AnomalyItem)
	Points   []AnomalyPoint `json:"points"`
	Evidence Evidence       `json:"evidence"`
	// Suggestions are rules that would stop its requests on its host and hit
	// no good one in memory (patterns.go), each with the rule loaded under
	// its id, if there is one.
	Suggestions []Suggested `json:"suggestions"`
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
	out := AnomalyDetail{Anomaly: an, Rules: a.rulesByAnomaly()[an.ID], Points: []AnomalyPoint{}}
	last := an.Last
	if an.End.IsZero() {
		last = time.Now()
	}
	// Every minute from a quarter of an hour before to one after, of those
	// still kept: a minute without requests is a 0, as it is for the
	// anomaly (a drop to nothing has no minutes).
	kept := minutesOf(l, an.Host)
	now := time.Now().Unix() / 60
	from := max(an.Start.Add(-15*time.Minute).Unix()/60, now-learn.Minutes+1)
	to := min(last.Add(15*time.Minute).Unix()/60, now-1)
	for m := from; m <= to; m++ {
		c := seriesCounts(kept, m, an.Route)
		out.Points = append(out.Points, AnomalyPoint{At: time.Unix(m*60, 0).UTC(), Value: learn.MetricOf(&c, an.Metric)})
	}
	out.Evidence = a.evidence(an, last)
	out.Suggestions = a.suggested(a.anomalySuggestions(an, last))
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
