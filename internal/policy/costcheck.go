package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
)

// ordinaryLarge are large requests that are still ordinary: a path, a
// query and a cookie of 8 KB each (what common proxies take in one line;
// nginx refuses longer by default), 30 more headers, over TLS, as a page
// load and as a form and a JSON post, and each with a response of 200 and
// of 404 for the rules that read it. A request past a rule's cost limit
// counts as a match of that rule, so a rule that goes past it on one of
// these would refuse such requests. Made anew for every check: an
// Activation is kept with its request.
func ordinaryLarge() []*engine.Request {
	long := strings.Repeat("a", 8<<10)
	fields := make([]string, 32)
	for i := range fields {
		fields[i] = fmt.Sprintf("%03d%s", i, strings.Repeat("a", 125))
	}
	var out []*engine.Request
	for _, v := range []struct {
		method, ctype string
		body          engine.BodyInfo
	}{
		{"GET", "", engine.BodyInfo{}},
		{"POST", "application/x-www-form-urlencoded", engine.BodyInfo{Type: "form", Length: 64 << 10, Fields: fields, FieldCount: len(fields), Complete: true}},
		{"POST", "application/json", engine.BodyInfo{Type: "json", Length: 64 << 10, Fields: fields, FieldCount: len(fields), Depth: 4, Complete: true}},
	} {
		for _, status := range []int{0, 200, 404} {
			h := map[string]string{
				"user-agent":      "Mozilla/5.0 " + strings.Repeat("a", 500),
				"accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
				"accept-language": "en-US,en;q=0.9",
				"cookie":          "session=" + long,
				"referer":         "https://www.example.com/" + long[:2000],
			}
			if v.ctype != "" {
				h["content-type"] = v.ctype
			}
			for i := range 30 {
				h[fmt.Sprintf("x-extra-%d", i)] = strings.Repeat("a", 256)
			}
			r := &engine.Request{Method: v.method, Scheme: "https", Host: "www.example.com", Proto: "HTTP/2.0",
				Path: "/" + long, Query: "q=" + long, Headers: h, Body: v.body, Status: status, DryRun: true}
			r.TLS.Present = true
			if v.body.Type != "" { // body.text, as long as the rules read it
				r.SetBodyText([]byte(strings.Repeat("a", engine.MaxBodyText)), v.body.Type)
			}
			out = append(out, r)
		}
	}
	return out
}

// CostWarnings names the policy rules that decide (block, tarpit,
// challenge, labyrinth), enforced or in shadow, and go past their cost
// limit on an ordinary large request: they would refuse such requests,
// since an overrun counts as a match. Measured, not estimated: a rule
// whose costly part waits behind a condition such requests do not meet
// is fine. Rules are checked with the modes they run with.
func CostWarnings(rules []engine.Rule) []string {
	var out []string
	reqs := ordinaryLarge()
	for _, er := range rules {
		r, ok := er.(*rule)
		if !ok || r.meta.Mode == engine.ModeOff {
			continue
		}
		switch r.meta.Action {
		case engine.ActionScore, engine.ActionAllow:
			continue
		}
		if !r.overruns(reqs) {
			continue
		}
		w := fmt.Sprintf("%s (%s): goes past its cost limit on an ordinary large request (an 8 KB path, query and cookie), "+
			"and would %s such requests", r.meta.ID, r.meta.File, r.meta.Action)
		if r.meta.Mode == engine.ModeShadow {
			w += " once enforced"
		}
		out = append(out, w+": make its costly part wait behind a cheap condition")
	}
	return out
}

// overruns reports whether the rule, its rate's by included, goes past its
// cost limit on one of the ordinary large requests. Nothing is counted.
func (r *rule) overruns(reqs []*engine.Request) bool {
	for _, req := range reqs {
		if (req.Status == 0) != (r.meta.Phase == engine.PhaseRequest) {
			continue // the request phase sees no status; the response phase one
		}
		if _, _, err := r.prg.Eval(r.inputs.vars(req)); errors.Is(evalErr(err), engine.ErrCostLimit) {
			return true
		}
		if r.rate != nil && r.rate.by != nil {
			if _, _, err := r.rate.by.Eval(r.rate.inputs.vars(req)); errors.Is(evalErr(err), engine.ErrCostLimit) {
				return true
			}
		}
	}
	return false
}
