package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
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

// HostThresholdsEntry is one entry of thresholds.hosts as GET
// /v1/thresholds lists it: the thresholds its hosts are decided by, and
// which of them the entry sets (the rest are thresholds').
type HostThresholdsEntry struct {
	Host string `json:"host"` // a host name or *.domain
	engine.Thresholds
	Sets []string `json:"sets"`
}

// ThresholdsReport is GET /v1/thresholds: the thresholds every host is
// decided by, and the hosts that have their own, the closest first.
type ThresholdsReport struct {
	engine.Thresholds
	Hosts []HostThresholdsEntry `json:"hosts"`
}

func thresholdsReport(cfg *config.Config) ThresholdsReport {
	rep := ThresholdsReport{Thresholds: cfg.Thresholds.Thresholds, Hosts: []HostThresholdsEntry{}}
	for _, h := range cfg.ThresholdHosts() {
		e := HostThresholdsEntry{Host: h.Pattern, Thresholds: h.Over(cfg.Thresholds.Thresholds), Sets: []string{}}
		for name, p := range map[string]*int{"challenge": h.Challenge, "tarpit": h.Tarpit, "block": h.Block} {
			if p != nil {
				e.Sets = append(e.Sets, name)
			}
		}
		slices.Sort(e.Sets)
		rep.Hosts = append(rep.Hosts, e)
	}
	return rep
}

func (a *API) getThresholds(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, thresholdsReport(a.Config()))
}

// ThresholdsRequest is the body of a preview or a change: the thresholds,
// for every host (Host empty) or for a host name or *.domain of its own
// (thresholds.hosts).
type ThresholdsRequest struct {
	Host string `json:"host,omitempty"`
	engine.Thresholds
}

func readThresholds(w http.ResponseWriter, r *http.Request) (ThresholdsRequest, bool) {
	var req ThresholdsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return req, false
	}
	if req.Host != "" {
		p, ok := config.HostPattern(req.Host)
		if !ok {
			writeErr(w, http.StatusBadRequest, "host: a host name, an address or *.domain, or none for every host")
			return req, false
		}
		req.Host = p
	}
	if err := checkThresholds(req.Thresholds); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return req, false
	}
	return req, true
}

// proposedHosts is thresholds.hosts with req: its entry for req.Host set
// to all three, in its place among the others.
func proposedHosts(cur []engine.HostRule, req ThresholdsRequest) []engine.HostRule {
	out := slices.DeleteFunc(slices.Clone(cur), func(h engine.HostRule) bool { return h.Pattern == req.Host })
	c, t, b := req.Challenge, req.Tarpit, req.Block
	out = append(out, engine.HostRule{Pattern: req.Host, HostThresholds: engine.HostThresholds{Challenge: &c, Tarpit: &t, Block: &b}})
	engine.SortHostRules(out)
	return out
}

// closest is the entry of hosts that decides host ("" for none).
func closest(hosts []engine.HostRule, host string) string {
	h := engine.NormalizeHost(host)
	for i := range hosts {
		if hosts[i].Covers(h) {
			return hosts[i].Pattern
		}
	}
	return ""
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
// other thresholds, for every host or one entry of thresholds.hosts.
// Nothing changes.
type ThresholdsPreview struct {
	Host     string            `json:"host,omitempty"`
	Now      engine.Thresholds `json:"now"` // for Host: what its hosts are decided by now
	Proposed engine.Thresholds `json:"proposed"`
	Checked  int               `json:"checked"` // decisions the rules made, of the hosts the change is for
	Since    time.Time         `json:"since,omitzero"`
	Changed  int               `json:"changed"`
	Shifts   []Shift           `json:"shifts"`
	Partial  bool              `json:"partial,omitempty"` // stopped before the end: too long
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
	req, ok := readThresholds(w, r)
	if !ok {
		return
	}
	if !a.testing.CompareAndSwap(false, true) { // one at a time, as rule tests: each looks through all of memory
		writeErr(w, http.StatusTooManyRequests, "another test is running; try again in a moment")
		return
	}
	defer a.testing.Store(false)
	cfg := a.Config()
	base, hosts := cfg.Thresholds.Thresholds, cfg.ThresholdHosts()
	// What the change would make: thresholds, or the host's own entry.
	newBase, newHosts := req.Thresholds, hosts
	res := ThresholdsPreview{Host: req.Host, Now: base, Proposed: req.Thresholds, Shifts: []Shift{}}
	if req.Host != "" {
		newBase, newHosts = base, proposedHosts(hosts, req)
		res.Now = base
		for _, h := range hosts {
			if h.Pattern == req.Host {
				res.Now = h.Over(base)
			}
		}
	}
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
		if req.Host != "" && closest(newHosts, e.Request.Host) != req.Host {
			return true // a host the entry would not decide
		}
		// What the rules decide with the thresholds that run now, whatever
		// ran then: a decision made before the last change counts too.
		now := engine.ThresholdsFor(base, hosts, e.Request.Host)
		next := engine.ThresholdsFor(newBase, newHosts, e.Request.Host)
		was := engine.Decide(enforcedMatches(&e.Decision, now.Block), now)
		res.Checked++
		res.Since = e.Request.Time
		will := engine.Decide(enforcedMatches(&e.Decision, next.Block), next)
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

func thresholdsText(th engine.Thresholds) string {
	return fmt.Sprintf("challenge %d, tarpit %d, block %d", th.Challenge, th.Tarpit, th.Block)
}

// writable answers the request and reports false when tempeh.yaml is not
// written here.
func (a *API) thresholdsWritable(w http.ResponseWriter) bool {
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return false
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change thresholds there")
		return false
	}
	return true
}

// setThresholds writes thresholds, or a host's entry of thresholds.hosts,
// into tempeh.yaml and reloads: every worker with cluster.redis. It holds
// thresholdsMu as a confirmed proposal does, so neither writes over what
// the other wrote after it checked.
func (a *API) setThresholds(w http.ResponseWriter, r *http.Request) {
	req, ok := readThresholds(w, r)
	if !ok {
		return
	}
	thresholdsMu.Lock()
	defer thresholdsMu.Unlock()
	a.putThresholds(w, r, req)
}

// putThresholds is setThresholds, for a caller holding thresholdsMu.
func (a *API) putThresholds(w http.ResponseWriter, r *http.Request, req ThresholdsRequest) {
	cfg := a.Config()
	var ops []ConfigOp
	if req.Host == "" {
		cur := cfg.Thresholds.Thresholds
		note(r, "thresholds", thresholdsText(req.Thresholds), "before", thresholdsText(cur))
		if req.Thresholds == cur {
			writeJSON(w, http.StatusOK, thresholdsReport(cfg))
			return
		}
		// One value each: a challenge of 0 is written too, so the file says it.
		ops = []ConfigOp{
			{Set: []string{"thresholds", "challenge"}, Value: req.Challenge},
			{Set: []string{"thresholds", "tarpit"}, Value: req.Tarpit},
			{Set: []string{"thresholds", "block"}, Value: req.Block},
		}
	} else {
		before := "none of its own"
		for _, h := range cfg.ThresholdHosts() {
			if h.Pattern == req.Host {
				before = thresholdsText(h.Over(cfg.Thresholds.Thresholds))
			}
		}
		note(r, "host", req.Host, "thresholds", thresholdsText(req.Thresholds), "before", before)
		if before == thresholdsText(req.Thresholds) {
			writeJSON(w, http.StatusOK, thresholdsReport(cfg))
			return
		}
		ops = []ConfigOp{{Set: []string{"thresholds", "hosts", req.Host}, KeyHost: true, Shape: ShapeThresholds,
			Value: req.Thresholds}}
	}
	if !a.thresholdsWritable(w) || !a.inFile(w, r, ops...) {
		return
	}
	writeJSON(w, http.StatusOK, thresholdsReport(a.Config()))
}

// removeHostThresholds takes a host's entry out of thresholds.hosts: its
// hosts are decided by thresholds again.
func (a *API) removeHostThresholds(w http.ResponseWriter, r *http.Request) {
	p, ok := config.HostPattern(r.PathValue("host"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "host: a host name, an address or *.domain")
		return
	}
	note(r, "host", p)
	thresholdsMu.Lock()
	defer thresholdsMu.Unlock()
	if !slices.ContainsFunc(a.Config().ThresholdHosts(), func(h engine.HostRule) bool { return h.Pattern == p }) {
		writeErr(w, http.StatusNotFound, "thresholds.hosts has no entry for "+p)
		return
	}
	op := ConfigOp{Delete: []string{"thresholds", "hosts", p}, KeyHost: true}
	if len(a.Config().ThresholdHosts()) == 1 {
		op = ConfigOp{Delete: []string{"thresholds", "hosts"}} // the last: no empty hosts: {} left behind
	}
	if !a.thresholdsWritable(w) || !a.inFile(w, r, op) {
		return
	}
	writeJSON(w, http.StatusOK, thresholdsReport(a.Config()))
}
