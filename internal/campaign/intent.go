package campaign

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Agent attack frameworks number every step of an attack, and their model
// writes the number into what it sends: artex-verify-i8920 as a
// User-Agent, pentest-i804759 or i3694canary as a name (Wiz, "Intent
// IDs", 2026-11-25). One installation counts on and on, whatever address
// it sends from: the steps tie its requests together where a residential
// proxy pool gives each of them another address. As agentic-intent-id in
// policies/default.yaml: only with one of the frameworks' words beside it.
var intentRE = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:(artex|antifox|pojun|pentest)[-_](?:[a-z]+[-_])*i([0-9]{1,9})|(?:probe|canary)[-_]i([0-9]{1,9})|i([0-9]{1,9})[-_]?canary)(?:[^a-z0-9]|$)`)

// Intent is the step number an agent framework put into a request, and
// the framework's word beside it ("agent" for a bare canary).
type Intent struct {
	Family string `json:"family"`
	Step   int    `json:"step"`
}

// intentWords are the words every step number stands beside: a text
// without one needs no regular expression.
var intentWords = []string{"artex", "antifox", "pojun", "pentest", "probe", "canary"}

// IntentOf finds the step number in a request's User-Agent, or its
// decoded path and query (the first 2 KB of each, as agentic-intent-id
// reads them: frameworks put the number up front). It runs for every
// attack event and every one a reader looks at: a few words are looked
// for first, the expression only where one is.
func IntentOf(r *engine.Request) (Intent, bool) {
	clip := func(s string) string {
		if len(s) > 2<<10 {
			return s[:2<<10]
		}
		return s
	}
	for _, s := range []string{clip(r.Headers["user-agent"]), clip(engine.Decode(engine.Decode(clip(r.Path)))) + "?" + clip(engine.Decode(engine.Decode(clip(r.Query))))} {
		low := strings.ToLower(s)
		if !slices.ContainsFunc(intentWords, func(w string) bool { return strings.Contains(low, w) }) {
			continue
		}
		m := intentRE.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		family, num := strings.ToLower(m[1]), m[2]
		if family == "" {
			family, num = "agent", m[3]+m[4]
		}
		if n, err := strconv.Atoi(num); err == nil {
			return Intent{Family: family, Step: n}, true
		}
	}
	return Intent{}, false
}

// Steps are the step numbers an agent run's attack carried: the lowest,
// the highest, and how many requests had one.
type Steps struct {
	First int    `json:"first"`
	Last  int    `json:"last"`
	Seen  uint64 `json:"seen"`
}

func (s *Steps) add(step int) {
	if s.Seen == 0 || step < s.First {
		s.First = step
	}
	if step > s.Last {
		s.Last = step
	}
	s.Seen++
}

// How a step joins a run: one with steps this close, of the same
// framework, that sent within this long. A busy installation counts tens
// of thousands of steps a day, its workers out of order; two installations
// far apart in their counts are two runs. Two close by look like one.
const (
	runGap  = 20000
	runIdle = 2 * time.Hour
)

// runOf is the agent run a step belongs to: an attack's under way or
// ended with steps close to it, or a new run named after its first step.
// Caller holds t.mu.
func (t *Tracker) runOf(in Intent, at time.Time) Actor {
	best, bestGap := "", runGap+1
	consider := func(a *Attack) {
		if a.Actor.Kind != "agent" || a.Steps == nil || at.Sub(a.Last) > runIdle || a.Last.Sub(at) > runIdle {
			return
		}
		if family, _, _ := strings.Cut(a.Actor.Value, " "); family != in.Family {
			return
		}
		gap := 0
		switch {
		case in.Step < a.Steps.First:
			gap = a.Steps.First - in.Step
		case in.Step > a.Steps.Last:
			gap = in.Step - a.Steps.Last
		}
		if gap < bestGap {
			best, bestGap = a.Actor.Value, gap
		}
	}
	for _, a := range t.open {
		consider(a)
	}
	for _, a := range t.ended {
		if at.Sub(a.Last) > runIdle {
			break // newest end first
		}
		consider(a)
	}
	if best == "" {
		best = in.Family + " i" + strconv.Itoa(in.Step)
	}
	return Actor{Kind: "agent", Value: best}
}
