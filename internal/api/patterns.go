package api

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/pattern"
	"github.com/0x3e4/tempeh/internal/stats"
)

// Patterns is GET /v1/patterns: rules that would stop what the requests
// tempeh did not take for good had in common, over a window (an hour by
// default), and that no good request in memory would have hit
// (internal/pattern).
type Patterns struct {
	Window      string               `json:"window"`
	Targets     int                  `json:"targets"` // requests the patterns were read from
	GoodOf      int                  `json:"good_of"` // good requests they were held against
	Suggestions []Suggested          `json:"suggestions"`
	found       []pattern.Suggestion // what the cache keeps: the rules' state is read on each answer
}

// Suggested is a suggestion, with the rule loaded under its id if it was
// added already: its mode and hits now.
type Suggested struct {
	pattern.Suggestion
	Rule *RuleNow `json:"rule,omitempty"`
}

// suggested pairs each suggestion with the rule of its id, if loaded.
func (a *API) suggested(ss []pattern.Suggestion) []Suggested {
	out := make([]Suggested, len(ss))
	var rules map[string]RuleNow
	if len(ss) > 0 {
		rules = a.loadedRules()
	}
	for i, s := range ss {
		out[i].Suggestion = s
		if r, ok := rules[s.ID]; ok {
			out[i].Rule = &r
		}
	}
	return out
}

// patternFeatures are what a rule can say of a request.
func patternFeatures(e *events.Event, withHost bool) []pattern.Feature {
	r := &e.Request
	path := engine.NormalizePath(r.Path)
	route := r.Route
	if route == "" {
		route = cost.Template(path)
	}
	fs := []pattern.Feature{{Kind: pattern.Route, Value: route}, {Kind: pattern.Method, Value: r.Method},
		{Kind: pattern.UAFamily, Value: r.Client.UAFamily}, {Kind: pattern.JA4, Value: r.TLS.JA4},
		{Kind: pattern.H1, Value: r.HTTP1.Fingerprint}, {Kind: pattern.Country, Value: r.Client.Country},
		{Kind: pattern.Category, Value: r.Client.Category}}
	if path != route {
		fs = append(fs, pattern.Feature{Kind: pattern.Path, Value: path})
	}
	if ua := r.Header("user-agent"); len(ua) <= 256 {
		fs = append(fs, pattern.Feature{Kind: pattern.UA, Value: ua})
	}
	if r.Client.ASN != 0 {
		fs = append(fs, pattern.Feature{Kind: pattern.Network, Value: strconv.FormatUint(uint64(r.Client.ASN), 10)})
	}
	if withHost {
		fs = append(fs, pattern.Feature{Kind: pattern.Host, Value: stats.Host(r.Host)})
	}
	return fs
}

// patternKnown says whether the good traffic of host ("" every host) brought
// a value lately (internal/learn), for the kinds learn knows.
func (a *API) patternKnown(host string) func(kind, value string) bool {
	l := a.Edge.Learn
	return func(kind, value string) bool {
		if l == nil {
			return false
		}
		switch kind {
		case pattern.Country:
			return l.Known(host, learn.Country, value)
		case pattern.Network:
			return l.Known(host, learn.Network, "AS"+value)
		case pattern.JA4:
			return l.Known(host, learn.JA4, value)
		case pattern.UAFamily:
			return l.Known(host, learn.UAFamily, value)
		case pattern.Route:
			if host != "" {
				return l.KnownRoute(host, value)
			}
			for _, h := range l.Hosts() {
				if l.KnownRoute(h, value) {
					return true
				}
			}
		}
		return false
	}
}

// What pattern.Find looks at: the newest targets and good requests.
const (
	patternTargets = 5000
	patternGood    = 20000
)

// patternSets splits the decisions in memory: the targets (the suspicious,
// learn.Suspicious, verified bots left out) that in picks, and the good
// ones of host ("" every host), newest first.
func (a *API) patternSets(host string, since time.Time, in func(e *events.Event) bool, withHost bool) (targets, good []pattern.Request) {
	l := a.Edge.Learn
	if l == nil || a.Edge.Events == nil {
		return nil, nil
	}
	// The newest only, as pattern.Find looks at no more: the log is held while
	// it is read, and requests wait to be recorded.
	a.Edge.Events.EachUntil(func(e *events.Event) bool {
		past := e.Request.Time.Before(since) // the log is newest first: no target from here on
		if (past || len(targets) >= patternTargets) && len(good) >= patternGood {
			return false
		}
		if host != "" && stats.Host(e.Request.Host) != host {
			return true
		}
		s := edge.LearnSample(e)
		if l.Good(s) {
			if len(good) < patternGood {
				good = append(good, pattern.Request{Features: patternFeatures(e, withHost)})
			}
			return true
		}
		if past || len(targets) >= patternTargets || !l.Suspicious(s) || e.Request.Client.BotVerified || !in(e) {
			return true
		}
		// Stopped is what tempeh did, not what a shadow rule wanted.
		stopped := e.Decision.Action != engine.ActionAllow || e.Ban != ""
		targets = append(targets, pattern.Request{Features: patternFeatures(e, withHost), Stopped: stopped})
		return true
	})
	return targets, good
}

// anomalySuggestions are the rules that would stop an anomaly's requests,
// on its host.
func (a *API) anomalySuggestions(an learn.Anomaly, last time.Time) []pattern.Suggestion {
	from, to := an.Start, last.Add(time.Minute)
	targets, good := a.patternSets(an.Host, from, func(e *events.Event) bool {
		if !e.Request.Time.Before(to) {
			return false
		}
		return an.Route == "" || cost.Template(engine.NormalizePath(e.Request.Path)) == an.Route
	}, an.Host == "")
	var scope []pattern.Feature
	if an.Host != "" {
		scope = []pattern.Feature{{Kind: pattern.Host, Value: an.Host}}
	}
	out := pattern.Find(targets, good, pattern.Options{Known: a.patternKnown(an.Host), Scope: scope, Tags: []string{anomalyTag(an.ID)}})
	if out == nil {
		out = []pattern.Suggestion{}
	}
	return out
}

// patternCache keeps a window's patterns a minute: the dashboard asks every
// refresh, and reading them goes through the decisions in memory.
type patternCache struct {
	sync.Mutex
	window string
	at     time.Time
	out    Patterns
}

func (a *API) listPatterns(w http.ResponseWriter, r *http.Request) {
	window := time.Hour
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute || d > 24*time.Hour {
			writeErr(w, http.StatusBadRequest, "window: a duration from 1m to 24h")
			return
		}
		window = d
	}
	key := window.String()
	out := a.patternsFor(key, window)
	out.Suggestions = a.suggested(out.found)
	writeJSON(w, http.StatusOK, out)
}

// patternsFor is a window's patterns, read again at most once a minute: one
// reading at a time, the answer written after.
func (a *API) patternsFor(key string, window time.Duration) Patterns {
	a.patterns.Lock()
	defer a.patterns.Unlock()
	if a.patterns.window == key && time.Since(a.patterns.at) < time.Minute {
		return a.patterns.out
	}
	since := time.Now().Add(-window)
	targets, good := a.patternSets("", since, func(*events.Event) bool { return true }, true)
	out := Patterns{Window: key, Targets: len(targets), GoodOf: len(good),
		found: pattern.Find(targets, good, pattern.Options{Known: a.patternKnown("")})}
	a.patterns.window, a.patterns.at, a.patterns.out = key, time.Now(), out
	return out
}
