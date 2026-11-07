package classify

import (
	"sort"

	"github.com/0x3e4/tempeh/internal/engine"
)

// What moves the bot score, in points out of 100.
const (
	scoreDeclared    = 100 // names a bot or tool: it says it is automated
	scoreNoUA        = 95  // sends no User-Agent at all
	scoreOther       = 70  // a User-Agent that is neither a browser nor a known bot
	scoreBrowser     = 10  // a browser, before the checks
	scoreTLS         = 45  // the handshake is not the browser's
	scoreOS          = 30  // the TCP stack is not the browser's OS
	scoreH2          = 30  // the HTTP/2 stack is not the browser's
	scoreGap         = 15  // each thing the browser always sends and the request lacks
	scoreGapMax      = 35
	scoreNoLanguage  = 15 // no Accept-Language, which every browser sends
	scoreHosting     = 20 // from a network that rents out servers
	scoreRelay       = 10 // TCP ends at a relay well before the TLS end
	scoreFast        = 15 // more requests in a minute than a person makes
	scoreWide        = 15 // more distinct paths in a minute than a person reads
	scoreReturning   = -15
	scoreCleared     = -30
	relayGapms       = 40
	fastRate1m       = 120
	wideDistinctPath = 60
)

// Score is how likely the request is automated, from 0 (a person in a
// browser) to 100 (a bot that says so). It weighs what classify and the
// tracker found: a declared bot or tool scores 100 whether verified or not,
// a browser claim is held to what that browser does, and a visitor that
// came back with tempeh's cookie or solved a challenge earlier counts
// against automation. Apply and the tracker must have run.
func Score(r *engine.Request, cleared bool) int {
	c := &r.Client
	var s int
	switch {
	case c.Bot != "":
		return scoreDeclared
	case c.UAFamily == "none":
		s = scoreNoUA
	case c.Category == Browser:
		s = scoreBrowser
	default:
		s = scoreOther
	}
	if c.UATLSMismatch {
		s += scoreTLS
	}
	if c.UAOSMismatch {
		s += scoreOS
	}
	if c.UAH2Mismatch {
		s += scoreH2
	}
	s += min(len(c.BrowserGaps)*scoreGap, scoreGapMax)
	if c.ClaimsBrowser && r.Header("accept-language") == "" {
		s += scoreNoLanguage
	}
	if c.Hosting {
		s += scoreHosting
	}
	if c.RTTGapms > relayGapms {
		s += scoreRelay
	}
	if c.Rate1m > fastRate1m {
		s += scoreFast
	}
	if c.DistinctPaths1m > wideDistinctPath {
		s += scoreWide
	}
	if c.Returning {
		s += scoreReturning
	}
	if cleared {
		s += scoreCleared
	}
	return min(max(s, 0), 100)
}

// ScoreBand groups bot scores for the stats: five bands of 20.
func ScoreBand(score int) string {
	switch {
	case score >= 80:
		return "80-100"
	case score >= 60:
		return "60-79"
	case score >= 40:
		return "40-59"
	case score >= 20:
		return "20-39"
	}
	return "0-19"
}

// BotInfo is a bot tempeh knows by name.
type BotInfo struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Operator string `json:"operator,omitempty"`
	Purpose  string `json:"purpose,omitempty"`
}

// Catalog lists the bots tempeh recognizes, once per name, by name.
func Catalog() []BotInfo {
	seen := map[string]bool{}
	var out []BotInfo
	for _, b := range bots {
		if seen[b.name] {
			continue
		}
		seen[b.name] = true
		out = append(out, BotInfo{Name: b.name, Category: b.category, Operator: b.operator, Purpose: b.purpose})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// BotCategories are the categories of automated clients, in the order a
// page lists them.
var BotCategories = []string{SearchEngine, AICrawler, AIAssistant, AIAgent, SEO, Monitoring, Tool, Scanner}
