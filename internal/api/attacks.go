package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/pattern"
)

// listAttacks is GET /v1/attacks: the attacks under way and those ended
// this week, each list in the order they matter (internal/campaign).
// host and kind narrow it, all=1 adds those too small to show, limit
// bounds each list (100).
func (a *API) listAttacks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := campaign.Filter{Host: engine.NormalizeHost(q.Get("host")), Kind: q.Get("kind"), All: q.Get("all") == "1"}
	if f.Kind != "" && !slices.Contains(campaign.Kinds, f.Kind) {
		writeErr(w, http.StatusBadRequest, "kind is one of exploit, credentials, recon, relay, scraping, flood, automation")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeErr(w, http.StatusBadRequest, "limit is 1 to 1000")
			return
		}
		f.Limit = n
	}
	l := a.Edge.Attacks.List(f)
	for _, vs := range [][]campaign.View{l.Open, l.Ended} {
		for i := range vs {
			a.judgeJA4Ban(&vs[i])
		}
	}
	writeJSON(w, http.StatusOK, l)
}

// AttackDetail is one attack at length: every list, the same actor's other
// attacks on the host, and the rules that would stop its requests and
// none of the good ones in memory (internal/pattern).
type AttackDetail struct {
	campaign.View
	Suggestions []Suggested `json:"suggestions"`
}

// getAttack is GET /v1/attacks/{id}: one attack at length.
func (a *API) getAttack(w http.ResponseWriter, r *http.Request) {
	v, ok := a.Edge.Attacks.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such attack")
		return
	}
	a.judgeJA4Ban(&v)
	writeJSON(w, http.StatusOK, AttackDetail{View: v, Suggestions: a.suggested(a.attackSuggestions(&v))})
}

// judgeJA4Ban says whether the attack's TLS fingerprint may be banned on
// every host: by the fingerprint, which the client cannot choose freely, and
// not by the User-Agent it claims. A headless Chrome has Chrome's; a
// fingerprint any host's visitors brought is never offered.
func (a *API) judgeJA4Ban(v *campaign.View) {
	l := a.Edge.Learn
	if v.Actor.Kind != "ja4" || l == nil {
		return
	}
	ja4, _, _ := strings.Cut(v.Actor.Value, " ")
	if ja4 == "" || l.Known("", "ja4", ja4) {
		return
	}
	for _, h := range l.Hosts() {
		if l.Known(h, "ja4", ja4) {
			return
		}
	}
	v.BanJA4 = true
}

// attackSuggestions are the rules that would stop an attack's requests still
// in memory, on its host: what its requests share that good ones lack.
func (a *API) attackSuggestions(v *campaign.View) []pattern.Suggestion {
	if v.Host == "" { // no host to hold it to: every host's requests would be read
		return []pattern.Suggestion{}
	}
	to := v.Last.Add(time.Second)
	targets, good := a.patternSets(v.Host, v.Start, func(e *events.Event) bool {
		if e.Request.Time.After(to) {
			return false
		}
		kind, actor, ok := a.Edge.Attacks.Of(e)
		return ok && kind == v.Kind && actor == v.Actor
	}, false)
	out := pattern.Find(targets, good, pattern.Options{Known: a.patternKnown(v.Host),
		Scope: []pattern.Feature{{Kind: pattern.Host, Value: v.Host}}, Tags: []string{v.Kind}})
	if out == nil {
		out = []pattern.Suggestion{}
	}
	return out
}
