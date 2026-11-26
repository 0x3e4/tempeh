package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/stats"
)

// summaryRows is the length of each list of a summary.
const summaryRows = 10

// EventSummary is what the matching decisions in memory add up to: what one
// client, network or path has been doing. It reaches back as far as the
// ring buffer does, and From says how far that was.
type EventSummary struct {
	Events        int                   `json:"events"`
	From          time.Time             `json:"from"`
	To            time.Time             `json:"to"`
	ResponseBytes int64                 `json:"response_bytes"`
	Actions       []stats.KV            `json:"actions"`
	Statuses      []stats.KV            `json:"statuses"`
	Top           map[string][]stats.KV `json:"top"`
	// Distinct counts the different values behind each list.
	Distinct map[string]int `json:"distinct"`
}

// summaryAgents is the list only a summary has.
const summaryAgents = "user_agents"

// tally adds up events one at a time. They stay where they are: copying a
// full ring buffer would hold every request up for far longer.
type tally struct {
	sum               EventSummary
	actions, statuses map[string]uint64
	top               map[string]map[string]uint64
}

func newTally() *tally {
	return &tally{actions: map[string]uint64{}, statuses: map[string]uint64{}, top: map[string]map[string]uint64{}}
}

func (t *tally) count(dim, key string) {
	if key == "" {
		return
	}
	if t.top[dim] == nil {
		t.top[dim] = map[string]uint64{}
	}
	t.top[dim][key]++
}

func (t *tally) add(e *events.Event) {
	r := &e.Request
	s := &t.sum
	// Another worker's decisions can arrive late, so the order proves nothing.
	if s.Events == 0 || r.Time.Before(s.From) {
		s.From = r.Time
	}
	if s.Events == 0 || r.Time.After(s.To) {
		s.To = r.Time
	}
	s.Events++
	s.ResponseBytes += max(e.ResponseBytes, 0)
	t.actions[string(e.Decision.Action)]++
	if r.Status > 0 {
		t.statuses[strconv.Itoa(r.Status)]++
	}
	path := stats.PathKey(r.Path)
	t.count(stats.Paths, path)
	if e.Decision.Action == "block" {
		t.count(stats.BlockedPaths, path)
	}
	t.count(stats.Clients, r.ClientIP)
	t.count(stats.Hosts, stats.Host(r.Host))
	t.count(stats.Countries, r.Client.Country)
	t.count(stats.Networks, edge.NetworkName(&r.Client))
	t.count(stats.Bots, edge.BotName(&r.Client))
	t.count(stats.BotScores, classify.ScoreBand(r.Client.BotScore))
	t.count(stats.JA4, r.TLS.JA4)
	t.count(summaryAgents, r.Headers["user-agent"])
	for _, ms := range [][]engine.Match{e.Decision.Matches, e.ResponseMatches} {
		for _, m := range ms {
			if !m.Overruled { // an allow rule overruled it: it did nothing
				t.count(stats.Rules, m.Rule)
			}
		}
	}
}

func (t *tally) summary() EventSummary {
	s := t.sum
	s.Actions, s.Statuses = stats.Sorted(t.actions, 0), stats.Sorted(t.statuses, 0)
	s.Top, s.Distinct = map[string][]stats.KV{}, map[string]int{}
	for dim, m := range t.top {
		s.Top[dim], s.Distinct[dim] = stats.Sorted(m, summaryRows), len(m)
	}
	return s
}

// eventSummary takes the filters of listEvents.
func (a *API) eventSummary(w http.ResponseWriter, r *http.Request) {
	filter, err := a.eventFilter(r.URL.Query())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	t := newTally()
	a.Edge.Events.Each(func(e *events.Event) {
		if filter(e) {
			t.add(e)
		}
	})
	writeJSON(w, http.StatusOK, t.summary())
}
