package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// ExceptionRequest is the body of POST and DELETE /v1/rules/{id}/exceptions:
// the exception's condition (CEL, as a rule's when) and why.
type ExceptionRequest struct {
	When string `json:"when"`
	Note string `json:"note,omitempty"`
}

// readException reads and checks the body of an exception request for rule
// id. loaded is false for a rule the rules in effect do not hold: only a
// removal goes on then (an exception kept for a rule that went).
func (a *API) readException(w http.ResponseWriter, r *http.Request) (st engine.RuleStat, req ExceptionRequest, loaded, ok bool) {
	id := r.PathValue("id")
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return st, req, false, false
	}
	req.When, req.Note = strings.TrimSpace(req.When), strings.TrimSpace(req.Note)
	note(r, "rule", id, "exception", req.When)
	st, loaded = a.findRule(id)
	if !loaded {
		st.ID = id
	}
	switch {
	case req.When == "":
		writeErr(w, http.StatusBadRequest, "when: the condition is missing")
		return st, req, loaded, false
	case len(req.When) > state.MaxExceptionWhen:
		writeErr(w, http.StatusBadRequest, "when: longer than 2000 characters")
		return st, req, loaded, false
	case len(req.Note) > state.MaxExceptionNote:
		writeErr(w, http.StatusBadRequest, "note: longer than 200 characters")
		return st, req, loaded, false
	}
	return st, req, loaded, true
}

// exceptionItem is an exception as tempeh.yaml holds it: when first.
func exceptionItem(when, note string) any {
	return struct {
		When string `yaml:"when" json:"when"`
		Note string `yaml:"note,omitempty" json:"note,omitempty"`
	}{when, note}
}

// addException gives a rule an exception: in tempeh.yaml where tempeh
// writes it (rule_exceptions), else in the data directory (or Redis), and
// takes it up.
func (a *API) addException(w http.ResponseWriter, r *http.Request) {
	st, req, loaded, ok := a.readException(w, r)
	if !ok {
		return
	}
	if !loaded {
		writeErr(w, http.StatusNotFound, "no loaded rule with id "+st.ID)
		return
	}
	if base := rulesource.BaseID(st.ID); base != st.ID {
		writeErr(w, http.StatusConflict, "this is the new version of a subscribed rule, which waits: give "+base+" the exception, it holds for both")
		return
	}
	_, resp, err := policy.CompileException(req.When)
	if err == nil && resp && st.Phase != engine.PhaseResponse.String() {
		err = errors.New("it reads resp, but the rule is done before the response")
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "when: "+err.Error())
		return
	}
	for _, e := range st.Exceptions {
		if e.When == req.When {
			writeErr(w, http.StatusConflict, "the rule has this exception already")
			return
		}
	}
	if yes, handled := a.toFile(w); handled {
		return
	} else if yes {
		if !a.inFile(w, r, ConfigOp{Append: []string{"rule_exceptions", st.ID}, Item: exceptionItem(req.When, req.Note), When: req.When}) {
			return
		}
	} else {
		if a.Exceptions == nil {
			writeErr(w, http.StatusConflict, "exceptions are kept in tempeh.yaml, which tempeh does not write here")
			return
		}
		e := state.RuleException{Rule: st.ID, When: req.When, Note: req.Note, By: a.actor(r), Added: time.Now()}
		if err := a.Exceptions.Add(e); err != nil {
			failed(w, err)
			return
		}
		if _, err := a.Reload(); err != nil {
			writeErr(w, http.StatusInternalServerError, "exception saved, reload failed: "+err.Error())
			return
		}
	}
	st, _ = a.findRule(st.ID)
	writeJSON(w, http.StatusOK, st)
}

// removeException takes a rule's exception out wherever it is kept: from
// the data directory's table, and from tempeh.yaml where tempeh writes it.
// The rule's other items in the file stay, those that did not load or were
// written by hand since included. One kept for a rule that went can be
// taken out too.
func (a *API) removeException(w http.ResponseWriter, r *http.Request) {
	st, req, loaded, ok := a.readException(w, r)
	if !ok {
		return
	}
	inFile := false
	for _, e := range st.Exceptions {
		if e.When == req.When && e.From == engine.FromConfig {
			inFile = true
		}
	}
	if !inFile { // the file may hold it all the same: not loaded, or edited by hand since
		for _, e := range a.Config().RuleExceptions[st.ID] {
			inFile = inFile || strings.TrimSpace(e.When) == req.When
		}
	}
	stored := false
	if a.Exceptions != nil {
		var err error
		if stored, err = a.Exceptions.Remove(st.ID, req.When); err != nil {
			failed(w, err)
			return
		}
	}
	switch {
	case inFile:
		yes, handled := a.toFile(w)
		if handled {
			return
		}
		if !yes {
			writeErr(w, http.StatusConflict, "the exception is in tempeh.yaml, which tempeh does not write: take it out there")
			return
		}
		if !a.inFile(w, r, ConfigOp{Remove: []string{"rule_exceptions", st.ID}, When: req.When}) {
			return
		}
		// Read again from the file with the reload: what it holds now, by
		// hand too. Left with none, the rule's key goes as well.
		if l, there := a.Config().RuleExceptions[st.ID]; there && len(l) == 0 {
			if !a.inFile(w, r, ConfigOp{Delete: []string{"rule_exceptions", st.ID}}) {
				return
			}
		}
	case stored:
		if _, err := a.Reload(); err != nil {
			writeErr(w, http.StatusInternalServerError, "exception removed, reload failed: "+err.Error())
			return
		}
	default:
		writeErr(w, http.StatusNotFound, "the rule has no such exception")
		return
	}
	if loaded {
		st, _ = a.findRule(st.ID)
	}
	writeJSON(w, http.StatusOK, st)
}

// sameWhen matches the exceptions in tempeh.yaml with this condition.
func sameWhen(when string) func(*yaml.Node) bool {
	return func(item *yaml.Node) bool {
		if item.Kind != yaml.MappingNode {
			return false
		}
		for i := 0; i+1 < len(item.Content); i += 2 {
			if k, v := item.Content[i].Value, item.Content[i+1]; k == "when" {
				return v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) == when
			}
		}
		return false
	}
}

// ExceptionPart is a piece of an exception's condition, from a decision:
// its host, path, route, network or address, as CEL.
type ExceptionPart struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	When  string `json:"when"`
}

// exceptionParts are the pieces of a condition that a decision's request
// meets, quoted for CEL: the request's values are the client's.
func exceptionParts(q *engine.Request) []ExceptionPart {
	var out []ExceptionPart
	// What is not UTF-8 is left out: quoted, a byte 0xff reads as U+00FF to CEL,
	// and the condition would not hold for the request it came from.
	add := func(key, value, when string) {
		if utf8.ValidString(value) {
			out = append(out, ExceptionPart{Key: key, Value: value, When: when})
		}
	}
	if h := engine.NormalizeHost(q.Host); h != "" {
		add("host", h, "req.host_normalized == "+strconv.Quote(h))
	}
	p := engine.NormalizePath(q.Path)
	if q.Route != "" && q.Route != p {
		add("route", q.Route, "req.route == "+strconv.Quote(q.Route))
	}
	if p != "" {
		add("path", p, "req.path_normalized == "+strconv.Quote(p))
	}
	if q.Client.ASN != 0 {
		add("network", strings.TrimSpace(fmt.Sprintf("AS%d %s", q.Client.ASN, q.Client.ASOrg)), fmt.Sprintf("client.asn == %d", q.Client.ASN))
	}
	// A pseudonym (privacy.addresses) is no address a request comes from.
	if a, err := netip.ParseAddr(q.ClientIP); err == nil {
		add("address", a.String(), "client.ip == "+strconv.Quote(a.String()))
	}
	return out
}

// eventException answers GET /api/events/{id}/exception: the pieces of an
// exception that decision's request meets.
func (a *API) eventException(w http.ResponseWriter, r *http.Request) {
	ev, ok := a.Edge.Events.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such decision in memory")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"parts": exceptionParts(&ev.Request)})
}

// ExceptionTest is what an exception would take of the decisions in this
// worker's memory where its rule matched.
type ExceptionTest struct {
	Checked int `json:"checked"` // the decisions looked at
	Matched int `json:"matched"` // where the rule matched
	Taken   int `json:"taken"`   // of those, where the exception holds
	// Examples, newest first: what it would take, and what it would leave.
	TakenSamples []TestMatch `json:"taken_samples"`
	LeftSamples  []TestMatch `json:"left_samples"`
	Partial      bool        `json:"partial,omitempty"`
}

// testException answers POST /api/rules/{id}/exceptions/test: what the
// exception in the body would take. It changes nothing.
func (a *API) testException(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req ExceptionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	st, ok := a.findRule(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no loaded rule with id "+id)
		return
	}
	req.When = strings.TrimSpace(req.When)
	if len(req.When) > state.MaxExceptionWhen {
		writeErr(w, http.StatusBadRequest, "when: longer than 2000 characters")
		return
	}
	cond, resp, err := policy.CompileException(req.When)
	if err == nil && resp && st.Phase != engine.PhaseResponse.String() {
		err = errors.New("it reads resp, but the rule is done before the response")
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "when: "+err.Error())
		return
	}
	if !a.testing.CompareAndSwap(false, true) { // one at a time, as rule tests: each looks through all of memory
		writeErr(w, http.StatusTooManyRequests, "another test is running; try again in a moment")
		return
	}
	defer a.testing.Store(false)
	const samples = 5
	res := ExceptionTest{TakenSamples: []TestMatch{}, LeftSamples: []TestMatch{}}
	deadline := time.Now().Add(testTimeout)
	// Only the decisions the rule matched are copied out of memory.
	matched := a.Edge.Events.Recent(1<<30, func(ev *events.Event) bool { res.Checked++; return matchedAny(ev, id) })
	for i, ev := range matched { // newest first
		if i%256 == 0 && (r.Context().Err() != nil || time.Now().After(deadline)) {
			res.Partial = true
			break
		}
		res.Matched++
		q := ev.Request
		holds, err := cond.Holds(&q)
		if st.Action == engine.ActionAllow && err != nil {
			holds = true // as the engine takes it
		}
		list := &res.LeftSamples
		if holds {
			res.Taken++
			list = &res.TakenSamples
		}
		if len(*list) < samples {
			*list = append(*list, TestMatch{ID: q.ID, Time: q.Time, ClientIP: q.ClientIP, Method: q.Method, Host: q.Host, URI: q.URI(),
				Status: q.Status, Action: string(ev.Decision.Action), Node: ev.Node})
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// matchedAny says whether the rule matched e at all: excepted or
// overruled, too.
func matchedAny(e *events.Event, rule string) bool {
	for _, ms := range [][]engine.Match{e.Decision.Matches, e.ResponseMatches} {
		for _, m := range ms {
			if m.Rule == rule {
				return true
			}
		}
	}
	return false
}
