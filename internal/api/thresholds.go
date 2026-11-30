package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// maxThreshold bounds what the dashboard takes: rules score in tens.
const maxThreshold = 10_000

// checkThresholds says what is wrong with th, if anything: block above
// 0; tarpit 0 (off) or below block; challenge 0 (off) or below both.
// tempeh.yaml takes a tarpit at or above block too, where it never acts;
// here that is a slip.
func checkThresholds(th engine.Thresholds) error {
	switch {
	case th.Block < 1 || th.Block > maxThreshold:
		return fmt.Errorf("block: from 1 to %d", maxThreshold)
	case th.Tarpit < 0 || th.Tarpit > 0 && th.Tarpit >= th.Block:
		return fmt.Errorf("tarpit: 0 (off) or below block (%d)", th.Block)
	case th.Challenge < 0 || th.Challenge > 0 && (th.Challenge >= th.Block || th.Tarpit > 0 && th.Challenge >= th.Tarpit):
		return fmt.Errorf("challenge: 0 (off) or below tarpit and block")
	}
	return nil
}

// Shift is how many decisions went from one action to another.
type Shift struct {
	From    engine.Action `json:"from"`
	To      engine.Action `json:"to"`
	Count   int           `json:"count"`
	Samples []string      `json:"samples"` // request ids, the newest first, up to 3
}

// ThresholdsPreview is POST /v1/thresholds/preview: what the rules would
// have decided over the decisions of the last 24 hours in memory with
// other thresholds. Nothing changes.
type ThresholdsPreview struct {
	Now      engine.Thresholds `json:"now"`
	Proposed engine.Thresholds `json:"proposed"`
	Checked  int               `json:"checked"` // decisions the rules made
	Since    time.Time         `json:"since,omitzero"`
	Changed  int               `json:"changed"`
	Shifts   []Shift           `json:"shifts"`
	Partial  bool              `json:"partial,omitempty"` // stopped before the end: too long
}

func readThresholds(w http.ResponseWriter, r *http.Request) (engine.Thresholds, bool) {
	var th engine.Thresholds
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&th); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return th, false
	}
	if err := checkThresholds(th); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return th, false
	}
	return th, true
}

// enforcedMatches are the matches of d that decided: enforced, not
// overruled by an allow rule. The client's reputation counts at most
// block, as the engine caps it.
func enforcedMatches(d *engine.Decision, block int) []engine.Match {
	out := make([]engine.Match, 0, len(d.Matches))
	for _, m := range d.Matches {
		if m.Mode != engine.ModeEnforce || m.Overruled {
			continue
		}
		if m.Rule == "reputation" && m.Source == "state" {
			m.Score = min(m.Score, block)
		}
		out = append(out, m)
	}
	return out
}

// byTheRules reports whether the rules decided d, as the engine words it:
// nothing matched (allow), a score reached a threshold, or an enforced
// rule asked for its action. What tempeh decided after the rules (a
// solved challenge, a bypass, the waiting room, a misdirected host) has
// another reason.
func byTheRules(d *engine.Decision) bool {
	switch {
	case d.Reason == "":
		return d.Action == engine.ActionAllow
	case strings.HasPrefix(d.Reason, "score "):
		return true
	}
	for _, m := range d.Matches {
		if m.Rule == d.Reason && m.Mode == engine.ModeEnforce && m.Action == d.Action {
			return true
		}
	}
	return false
}

func (a *API) previewThresholds(w http.ResponseWriter, r *http.Request) {
	proposed, ok := readThresholds(w, r)
	if !ok {
		return
	}
	if !a.testing.CompareAndSwap(false, true) { // one at a time, as rule tests: each looks through all of memory
		writeErr(w, http.StatusTooManyRequests, "another test is running; try again in a moment")
		return
	}
	defer a.testing.Store(false)
	now := a.Config().Thresholds
	res := ThresholdsPreview{Now: now, Proposed: proposed, Shifts: []Shift{}}
	from := time.Now().Add(-24 * time.Hour)
	deadline := time.Now().Add(testTimeout)
	by := map[[2]engine.Action]*Shift{}
	i := 0
	a.Edge.Events.EachUntil(func(e *events.Event) bool { // newest first
		if i++; i%1024 == 0 && (r.Context().Err() != nil || time.Now().After(deadline)) {
			res.Partial = true
			return false
		}
		if e.Request.Time.Before(from) {
			return false
		}
		if !byTheRules(&e.Decision) {
			return true // a bypass, a solved challenge, the waiting room: other thresholds change nothing
		}
		// What the rules decide with the thresholds that run now, whatever
		// ran then: a decision made before the last change counts too.
		was := engine.Decide(enforcedMatches(&e.Decision, now.Block), now)
		res.Checked++
		res.Since = e.Request.Time
		will := engine.Decide(enforcedMatches(&e.Decision, proposed.Block), proposed)
		if will == was {
			return true
		}
		res.Changed++
		k := [2]engine.Action{was, will}
		s := by[k]
		if s == nil {
			s = &Shift{From: was, To: will, Samples: []string{}}
			by[k] = s
		}
		s.Count++
		if len(s.Samples) < 3 {
			s.Samples = append(s.Samples, e.Request.ID)
		}
		return true
	})
	for _, s := range by {
		res.Shifts = append(res.Shifts, *s)
	}
	slices.SortFunc(res.Shifts, func(x, y Shift) int {
		if x.Count != y.Count {
			return y.Count - x.Count
		}
		return strings.Compare(string(x.From)+" "+string(x.To), string(y.From)+" "+string(y.To))
	})
	writeJSON(w, http.StatusOK, res)
}

// setThresholds writes thresholds into tempeh.yaml and reloads: every
// worker with cluster.redis.
func (a *API) setThresholds(w http.ResponseWriter, r *http.Request) {
	th, ok := readThresholds(w, r)
	if !ok {
		return
	}
	cur := a.Config().Thresholds
	note(r, "thresholds", fmt.Sprintf("challenge %d, tarpit %d, block %d", th.Challenge, th.Tarpit, th.Block),
		"before", fmt.Sprintf("challenge %d, tarpit %d, block %d", cur.Challenge, cur.Tarpit, cur.Block))
	if th == cur {
		writeJSON(w, http.StatusOK, th)
		return
	}
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change thresholds there")
		return
	}
	// One value each: a challenge of 0 is written too, so the file says it.
	ops := []ConfigOp{
		{Set: []string{"thresholds", "challenge"}, Value: th.Challenge},
		{Set: []string{"thresholds", "tarpit"}, Value: th.Tarpit},
		{Set: []string{"thresholds", "block"}, Value: th.Block},
	}
	if !a.inFile(w, r, ops...) {
		return
	}
	writeJSON(w, http.StatusOK, a.Config().Thresholds)
}
