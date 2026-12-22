package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/sigma"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// ModeRequest is the body of PATCH /v1/rules/{id}. An empty mode removes
// the override, so the rule's own mode applies again.
type ModeRequest struct {
	Mode string `json:"mode"`
}

func (a *API) findRule(id string) (engine.RuleStat, bool) {
	for _, st := range a.Edge.Engine.Rules().Stats() {
		if st.ID == id {
			return st, true
		}
	}
	return engine.RuleStat{}, false
}

func (a *API) setRuleMode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req ModeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	note(r, "rule", id, "mode", req.Mode)
	if _, ok := a.findRule(id); !ok && req.Mode != "" {
		writeErr(w, http.StatusNotFound, "no loaded rule with id "+id)
		return
	}
	if rulesource.IsNext(id) {
		writeErr(w, http.StatusConflict, "this is the new version of a subscribed rule, which waits: take it, then set its mode")
		return
	}
	if req.Mode != "" && req.Mode != string(engine.ModeEnforce) && req.Mode != string(engine.ModeShadow) && req.Mode != string(engine.ModeOff) {
		writeErr(w, http.StatusBadRequest, "mode: enforce, shadow or off, or empty for the rule's own")
		return
	}
	if yes, handled := a.toFile(w); handled {
		return
	} else if yes {
		change := ConfigOp{Set: []string{"rule_modes", id}, Value: req.Mode}
		if req.Mode == "" {
			change = ConfigOp{Delete: []string{"rule_modes", id}}
		}
		// An override kept here before would stand over the file's.
		dropped := a.Modes.All()[id] != ""
		if dropped {
			if err := a.Modes.Set(id, ""); err != nil {
				failed(w, err)
				return
			}
		}
		if !a.inFile(w, r, change) {
			return
		}
		if dropped { // inFile reloads for the file; this is for the override that went
			if _, err := a.Reload(); err != nil {
				writeErr(w, http.StatusInternalServerError, "written to tempeh.yaml, but the reload failed: "+err.Error())
				return
			}
		}
		st, _ := a.findRule(id)
		writeJSON(w, http.StatusOK, st)
		return
	}
	if err := a.Modes.Set(id, engine.Mode(req.Mode)); errors.Is(err, state.ErrNotShared) {
		failed(w, err)
		return
	} else if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "override saved, reload failed: "+err.Error())
		return
	}
	st, _ := a.findRule(id)
	writeJSON(w, http.StatusOK, st)
}

// CustomRule describes a rule in the custom Sigma directory.
type CustomRule struct {
	ID     string `json:"id"`
	Title  string `json:"title,omitempty"`
	Level  string `json:"level,omitempty"`
	File   string `json:"file"`
	Mode   string `json:"mode,omitempty"` // effective mode, if loaded
	Hits   uint64 `json:"hits"`
	Loaded bool   `json:"loaded"`
	Error  string `json:"error,omitempty"`
}

var ruleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (a *API) customDir(w http.ResponseWriter) (string, *config.Config, bool) {
	cfg := a.Config()
	if cfg.Sigma.CustomDir == "" {
		writeErr(w, http.StatusConflict, "uploads are disabled: set sigma.custom_dir to a writable directory")
		return "", nil, false
	}
	return cfg.Sigma.CustomDir, cfg, true
}

func (a *API) listSigma(w http.ResponseWriter, _ *http.Request) {
	dir, cfg, ok := a.customDir(w)
	if !ok {
		return
	}
	files, _ := policy.Expand([]string{dir})
	out := []CustomRule{}
	for _, f := range files {
		cr := CustomRule{File: filepath.Base(f)}
		data, err := os.ReadFile(f)
		if err == nil {
			var r engine.Rule
			if r, err = sigma.Compile(data, cfg.Sigma.Options); err == nil {
				m := r.Meta()
				cr.ID, cr.Title, cr.Level = m.ID, m.Title, m.Level
				if st, ok := a.findRule(m.ID); ok {
					cr.Loaded, cr.Mode, cr.Hits = true, string(st.Mode), a.RuleHits.Total(st.ID, st.Hits)
				}
			}
		}
		if err != nil {
			cr.Error = err.Error()
		}
		out = append(out, cr)
	}
	writeJSON(w, http.StatusOK, out)
}

const maxRuleBytes = 256 << 10

func readRule(w http.ResponseWriter, r *http.Request, opt sigma.Options) ([]byte, engine.Rule, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRuleBytes))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "rule too large")
		return nil, nil, false
	}
	rule, err := sigma.Compile(data, opt)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid or unsupported Sigma rule: "+err.Error())
		return nil, nil, false
	}
	return data, rule, true
}

// addSigma stores an uploaded rule in the custom directory and reloads.
// Its id decides whether it is new or replaces one uploaded earlier. ?mode=
// sets its mode (addMode): shadow (default), enforce, off, "rule" for the
// mode its status gives, or keep.
func (a *API) addSigma(w http.ResponseWriter, r *http.Request) {
	dir, cfg, ok := a.customDir(w)
	if !ok {
		return
	}
	mode, ok := addMode(w, r)
	if !ok {
		return
	}
	data, rule, ok := readRule(w, r, cfg.Sigma.Options)
	if !ok {
		return
	}
	id := rule.Meta().ID
	note(r, "rule", id, "mode", mode, "title", rule.Meta().Title)
	if !ruleID.MatchString(id) {
		writeErr(w, http.StatusUnprocessableEntity, "the rule needs an id of letters, digits, '.', '_' or '-' (a UUID is customary)")
		return
	}
	path := filepath.Join(dir, id+".yml")
	if st, exists := a.findRule(id); exists && filepath.Clean(st.File) != filepath.Clean(path) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("rule id %s is already used by %s", id, st.File))
		return
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		failed(w, err)
		return
	}
	replaced := fileThere(path)
	if err := state.WriteFileAtomic(path, data, 0o640); err != nil {
		failed(w, err)
		return
	}
	if a.SigmaStore != nil {
		if err := a.SigmaStore.Put(id, string(data)); err != nil {
			writeErr(w, http.StatusInternalServerError, "rule saved here, not passed on to the other workers: "+err.Error())
			return
		}
	}
	if err := a.setAddedMode(id, mode, replaced); err != nil {
		failed(w, err)
		return
	}
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "rule saved, reload failed: "+err.Error())
		return
	}
	st, loaded := a.findRule(id)
	if !loaded {
		writeErr(w, http.StatusInternalServerError, "rule saved but not loaded; see `tempeh ctl reload`")
		return
	}
	writeJSON(w, http.StatusCreated, st)
}

func (a *API) removeSigma(w http.ResponseWriter, r *http.Request) {
	dir, _, ok := a.customDir(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	note(r, "rule", id)
	if !ruleID.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	err := os.Remove(filepath.Join(dir, id+".yml"))
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusNotFound, "no uploaded rule with id "+id)
		return
	}
	if err != nil {
		failed(w, err)
		return
	}
	if a.SigmaStore != nil {
		if err := a.SigmaStore.Delete(id); err != nil {
			writeErr(w, http.StatusInternalServerError, "rule removed here, not on the other workers: "+err.Error())
			return
		}
	}
	_ = a.Modes.Set(id, "")
	_ = a.RuleHits.Forget(id) // a rule added later under its id starts from zero
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "rule removed, reload failed: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// TestResult is the response of POST /v1/sigma/test.
type TestResult struct {
	Rule    engine.Meta `json:"rule"`
	Source  string      `json:"source"` // "memory" or "history <window>"
	Checked int         `json:"checked"`
	Matched int         `json:"matched"`
	Partial bool        `json:"partial,omitempty"` // the logs could not all be read in time
	Samples []TestMatch `json:"samples"`           // newest first
	Note    string      `json:"note"`
}

// TestMatch is a recorded request the tested rule matches.
type TestMatch struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	ClientIP string    `json:"client_ip"`
	Method   string    `json:"method"`
	Host     string    `json:"host"`
	URI      string    `json:"uri"`
	Status   int       `json:"status"`
	Action   string    `json:"recorded_action"`
	Node     string    `json:"node,omitempty"`
	// Reads are the values the rule's condition reads of the request (why
	// it matched); Request the recorded request, to look at in place.
	Reads   []engine.Read   `json:"reads,omitempty"`
	Request *engine.Request `json:"request,omitempty"`
}

// testSigma evaluates a rule without loading it, to see what it would
// match before enabling it: against the requests in memory, or with
// ?since=24h the event logs of every worker.
func (a *API) testSigma(w http.ResponseWriter, r *http.Request) {
	cfg := a.Config()
	since, err := parseSince(r.URL.Query().Get("since"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, rule, ok := readRule(w, r, cfg.Sigma.Options)
	if !ok {
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("samples"))
	if n <= 0 || n > 200 {
		n = 20
	}
	if !a.testing.CompareAndSwap(false, true) {
		writeErr(w, http.StatusTooManyRequests, "another rule test is running; try again in a moment")
		return
	}
	defer a.testing.Store(false)
	writeJSON(w, http.StatusOK, a.testRule(r.Context(), rule, since, n))
}

// matches evaluates a rule like the edge does: request phase first, then
// the response phase with the recorded status if the result depended on it.
func matches(rule engine.Rule, ev events.Event) bool {
	q := ev.Request
	status := q.Status
	q.Status = 0
	res, err := rule.Eval(&q, engine.PhaseRequest)
	if err == nil && res == engine.Unknown {
		q.Status = status
		res, err = rule.Eval(&q, engine.PhaseResponse)
	}
	return tested(rule, res, err)
}

// tested reports whether a rule tried on a request matched, as the engine
// counts it: a request past the cost limit of a rule that decides (not
// one that scores or allows) is a match.
func tested(rule engine.Rule, res engine.Tri, err error) bool {
	if err != nil {
		a := rule.Meta().Action
		return errors.Is(err, engine.ErrCostLimit) && a != engine.ActionScore && a != engine.ActionAllow
	}
	return res == engine.True
}

func (a *API) stats(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Stats == nil {
		writeErr(w, http.StatusNotFound, "stats are disabled")
		return
	}
	q := r.URL.Query()
	all := q.Get("window") == "all"
	window, err := time.Hour, error(nil)
	if !all {
		window, err = parseDuration(q.Get("window"), time.Hour)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "window: "+err.Error())
		return
	}
	// Default step: about 60 points over the window.
	step, err := parseDuration(q.Get("step"), max(window/60, time.Minute))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "step: "+err.Error())
		return
	}
	top, _ := strconv.Atoi(q.Get("top"))
	if top <= 0 || top > 100 {
		top = 10
	}
	// compare: the window before too, to set the figures against.
	compare := q.Get("compare") == "1" || q.Get("compare") == "true"
	if host := q.Get("host"); host != "" {
		rep, ok := a.Edge.Stats.QueryHost(host, window, step, top)
		if all {
			rep, ok = a.Edge.Stats.QueryAll(stats.Host(host), top)
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "no stats for this host: hosts get their own stats when listed in stats.hosts, "+
				"or as one of the first stats.max_hosts hosts seen")
			return
		}
		rep.Host = stats.Host(host)
		if compare && !all {
			rep.Previous = a.Edge.Stats.PreviousHost(host, window)
		}
		writeJSON(w, http.StatusOK, rep)
		return
	}
	rep := a.Edge.Stats.Query(window, step, top)
	if compare && !all {
		rep.Previous = a.Edge.Stats.Previous(window)
	}
	rep.Hosts = a.Edge.Stats.TrackedHosts()
	rep.HostRequests = a.Edge.Stats.HostRequests(window)
	if all {
		if days, ok := a.Edge.Stats.QueryAll("", top); ok {
			rep = days
			rep.HostRequests = a.Edge.Stats.HostRequestsAll()
			// A host that went quiet still has its days.
			rep.Hosts = slices.Compact(slices.Sorted(maps.Keys(rep.HostRequests)))
			for _, h := range a.Edge.Stats.TrackedHosts() {
				if _, ok := rep.HostRequests[h]; !ok {
					rep.Hosts = append(rep.Hosts, h)
				}
			}
		}
	}
	rep.Lifetime = a.Edge.Stats.Saved()
	writeJSON(w, http.StatusOK, rep)
}

// parseDuration accepts Go durations ("90m"), plain seconds ("3600", as
// Grafana's ${__range_s} produces) and a "d" suffix for days.
func parseDuration(s string, def time.Duration) (time.Duration, error) {
	switch {
	case s == "":
		return def, nil
	case strings.HasSuffix(s, "d"):
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		return time.Duration(n) * 24 * time.Hour, err
	}
	if n, err := strconv.Atoi(s); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return time.ParseDuration(s)
}
