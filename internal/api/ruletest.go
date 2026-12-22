package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/sigma"
)

// Rule tests evaluate a rule that is not loaded: against the requests in
// memory, against the event logs on disk, or against one request pasted
// in. Nothing is loaded or changed.

const (
	maxHistory  = 7 * 24 * time.Hour
	testTimeout = 30 * time.Second
)

// RuleTest is the body of POST /api/rules/test (dashboard).
type RuleTest struct {
	Kind    string `json:"kind"`    // sigma (default) or policy (CEL)
	Rule    string `json:"rule"`    // YAML; optional with a request
	Since   string `json:"since"`   // "" or "memory": the requests in memory; a duration (24h): the event logs
	Request string `json:"request"` // a raw HTTP request to test instead of recorded traffic
	Status  int    `json:"status"`  // the request's response status, for response-phase rules
	Samples int    `json:"samples"`
}

// RuleTestResult answers a RuleTest: a TestResult for recorded traffic, a
// Probe for a pasted request.
type RuleTestResult struct {
	*TestResult
	Probe *Probe `json:"probe,omitempty"`
	// Warnings are what the rule says that is likely a mistake: a value
	// compared with a constant of another kind (policy.TypeWarnings).
	Warnings []string `json:"warnings,omitempty"`
}

// Probe is what tempeh makes of one pasted request.
type Probe struct {
	Request engine.Request `json:"request"`
	// Matched: the tested rule matches (nil without a rule). NeedsStatus:
	// it depends on the response status, and none was given.
	Matched     *bool `json:"matched,omitempty"`
	NeedsStatus bool  `json:"needs_status,omitempty"`
	// Error is the tested rule's evaluation error, CEL's whole message: it
	// quotes the request pasted here, which only its sender sees. Decisions
	// keep it without the message (policy.HushedError).
	Error string `json:"error,omitempty"`
	// Reads are the values the rule's condition reads of it (why it matches
	// or not).
	Reads []engine.Read `json:"reads,omitempty"`
	// Decision is what the loaded rules decide (the client counted as new,
	// without reputation); BodyLimit a violation of limits.body.
	Decision  engine.Decision `json:"decision"`
	BodyLimit string          `json:"body_limit,omitempty"`
	Note      string          `json:"note"`
}

// wrappedRule tells whether src is a rule with "rules:" around it, as copied
// from a policy file.
func wrappedRule(src string) bool {
	var top map[string]any
	if yaml.Unmarshal([]byte(src), &top) != nil {
		return false
	}
	_, ok := top["rules"]
	return ok
}

// policySpec reads one CEL rule, as in a policy file, with or without
// "rules:" around it.
func policySpec(src string) (policy.Spec, error) {
	var top map[string]any
	if err := yaml.Unmarshal([]byte(src), &top); err != nil {
		return policy.Spec{}, err
	}
	dec := yaml.NewDecoder(strings.NewReader(src))
	dec.KnownFields(true)
	if _, ok := top["rules"]; !ok {
		var s policy.Spec
		err := dec.Decode(&s)
		return s, err
	}
	var f policy.File
	if err := dec.Decode(&f); err != nil {
		return policy.Spec{}, err
	}
	if len(f.Rules) != 1 {
		return policy.Spec{}, errors.New("one rule at a time")
	}
	return f.Rules[0], nil
}

// compileTestRule compiles a Sigma rule or a CEL policy rule (one rule, as
// in a policy file, with or without "rules:" around it).
func (a *API) compileTestRule(kind, src string) (engine.Rule, error) {
	switch kind {
	case "", "sigma":
		return sigma.Compile([]byte(src), a.Config().Sigma.Options)
	case "policy":
		spec, err := policySpec(src)
		if err != nil {
			return nil, err
		}
		return policy.Compile(spec, "")
	}
	return nil, fmt.Errorf("unknown rule kind %q (sigma or policy)", kind)
}

// RuleSource is the answer of GET /v1/rules/{id}/source: a loaded rule as
// written, for the rule tester to start from.
type RuleSource struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // sigma or policy, as the tester names them
	File   string `json:"file"` // its file's name, without the directory
	Source string `json:"source"`
}

// maxRuleFile bounds what is read to show one rule.
const maxRuleFile = 1 << 20

// ruleSource reads a loaded rule from its file: a Sigma rule is its file, a
// policy is its entry in the file's rules, comments kept. Only files a
// loaded rule came from are read.
func (a *API) ruleSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var meta *engine.Meta
	for _, rule := range a.Edge.Engine.Rules().Rules {
		if m := rule.Meta(); m.ID == id {
			meta = m
			break
		}
	}
	if meta == nil {
		writeErr(w, http.StatusNotFound, "no rule "+id+" is loaded")
		return
	}
	if meta.File == "" {
		writeErr(w, http.StatusNotFound, id+" has no file: it is built in")
		return
	}
	if src := a.subscribedText(meta); src != "" {
		writeJSON(w, http.StatusOK, RuleSource{ID: id, Kind: meta.Source, File: meta.Origin, Source: src})
		return
	}
	f, err := os.Open(meta.File)
	if err != nil {
		writeErr(w, http.StatusNotFound, "its file is gone: "+filepath.Base(meta.File))
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRuleFile+1))
	if err != nil || len(data) > maxRuleFile {
		writeErr(w, http.StatusUnprocessableEntity, "its file can't be read whole")
		return
	}
	out := RuleSource{ID: id, Kind: meta.Source, File: filepath.Base(meta.File), Source: string(data)}
	if meta.Source == "policy" {
		src, err := policyEntry(data, id)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		out.Source = src
	}
	writeJSON(w, http.StatusOK, out)
}

// policyEntry cuts the rule with id out of a policy file, as YAML of its
// own that the tester takes.
func policyEntry(data []byte, id string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) == 0 {
		return "", errors.New("its file is not YAML")
	}
	var list *yaml.Node
	switch root := doc.Content[0]; root.Kind {
	case yaml.SequenceNode:
		list = root
	case yaml.MappingNode:
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "rules" && root.Content[i+1].Kind == yaml.SequenceNode {
				list = root.Content[i+1]
			}
		}
		if list == nil { // a file of one rule
			list = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{root}}
		}
	}
	if list == nil {
		return "", errors.New("its file has no rules")
	}
	for _, item := range list.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(item.Content); i += 2 {
			if item.Content[i].Value == "id" && item.Content[i+1].Value == id {
				var b strings.Builder
				enc := yaml.NewEncoder(&b)
				enc.SetIndent(2)
				rule := *item
				rule.HeadComment = ""         // the section it sits in, not the rule
				rule.Style &^= yaml.FlowStyle // rules: [{id: …}] reads like any other rule
				if err := enc.Encode(&rule); err != nil {
					return "", err
				}
				return b.String(), nil
			}
		}
	}
	return "", errors.New("rule " + id + " is not in its file any more")
}

// testRule evaluates a rule against the requests in memory (since 0) or
// the event logs of the last since.
func (a *API) testRule(ctx context.Context, rule engine.Rule, since time.Duration, samples int) *TestResult {
	res := &TestResult{Rule: *rule.Meta(), Samples: []TestMatch{}, Source: "memory"}
	add := func(ev *events.Event) {
		res.Checked++
		if !matches(rule, *ev) {
			return
		}
		res.Matched++
		q := ev.Request // a copy: ev is the scan's, reused
		res.Samples = append(res.Samples, TestMatch{ID: q.ID, Time: q.Time, ClientIP: q.ClientIP, Method: q.Method, Host: q.Host, URI: q.URI(),
			Status: q.Status, Action: string(ev.Decision.Action), Node: ev.Node, Reads: engine.ReadsOf(rule, &q), Request: &q})
		if len(res.Samples) > 4*samples { // keep the newest
			newestFirst(res.Samples)
			res.Samples = res.Samples[:samples]
		}
	}
	if since == 0 {
		res.Note = "the requests in this worker's memory (events.ring); "
		deadline := time.Now().Add(testTimeout)
		for i, ev := range a.Edge.Events.Recent(1<<30, nil) {
			if i%256 == 0 && (ctx.Err() != nil || time.Now().After(deadline)) {
				res.Partial = true
				res.Note += fmt.Sprintf("stopped after %s, so only part of it; ", testTimeout)
				break
			}
			add(&ev)
		}
	} else {
		res.Source = "history " + since.String()
		res.Note = "the event logs of every worker since " + time.Now().Add(-since).UTC().Format(time.RFC3339) + "; "
		ctx, cancel := context.WithTimeout(ctx, testTimeout)
		defer cancel()
		_, err := a.Edge.Events.Scan(ctx, time.Now().Add(-since), func(ev *events.Event) bool { add(ev); return true })
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			res.Partial = true
			res.Note += fmt.Sprintf("stopped after %s, so only part of it; ", testTimeout)
		case err != nil:
			res.Partial = true
			res.Note += "not all of it could be read (" + err.Error() + "); "
		}
	}
	newestFirst(res.Samples)
	res.Samples = res.Samples[:min(len(res.Samples), samples)]
	res.Note += "recorded requests have credentials redacted, long values truncated, and only the body's shape, not its content"
	return res
}

func newestFirst(s []TestMatch) {
	slices.SortFunc(s, func(a, b TestMatch) int { return b.Time.Compare(a.Time) })
}

// parseSince reads a history window: "" or "memory" for the requests in
// memory (0), else a duration up to maxHistory.
func parseSince(s string) (time.Duration, error) {
	if s == "" || s == "memory" {
		return 0, nil
	}
	d, err := parseDuration(s, 0)
	if err != nil || d <= 0 || d > maxHistory {
		return 0, fmt.Errorf("since must be memory or a duration up to %s, got %q", maxHistory, s)
	}
	return d, nil
}

// probe runs one pasted request through what tempeh would do with it.
func (a *API) probe(raw string, rule engine.Rule, status int) (*Probe, error) {
	req, data, err := parseRawRequest(raw)
	if err != nil {
		return nil, err
	}
	var violation *body.Violation
	lim := a.Config().Limits.Body.For(req.Host)
	if len(data) > 0 {
		h := http.Header{}
		for k, v := range req.Headers {
			h.Set(k, v)
		}
		length := int64(len(data))
		if strings.Contains(strings.ToLower(req.Header("transfer-encoding")), "chunked") {
			length = -1
		}
		in := body.NewInspector(h, length, lim)
		in.CheckValues() // for the draft, whatever the rules in use read
		in.Write(data)
		in.Close()
		req.Body, violation = in.Info(), in.Err()
		req.SetBodyText(body.Start(h, data, engine.MaxBodyText), req.Body.Type)
	}
	classify.Apply(req, nil)
	p := &Probe{Decision: a.Edge.Engine.Rules().Evaluate(req)}
	if violation != nil {
		p.BodyLimit = violation.Error()
		m := engine.Match{Rule: "limits.body." + violation.Limit, Title: violation.Detail, Source: "limit",
			Mode: engine.ModeShadow, Action: engine.ActionBlock, Phase: engine.PhaseRequest.String()}
		p.Decision.ShadowAction = engine.ActionBlock
		if lim.Mode == body.Enforce {
			m.Mode = engine.ModeEnforce
			p.Decision.Action, p.Decision.Reason = engine.ActionBlock, violation.Error()
		}
		p.Decision.Matches = append(p.Decision.Matches, m)
	}
	if rule != nil {
		res, err := rule.Eval(req, engine.PhaseRequest)
		if err == nil && res == engine.Unknown {
			if status == 0 {
				p.NeedsStatus = true
			} else {
				req.Status = status
				res, err = rule.Eval(req, engine.PhaseResponse)
			}
		}
		if err != nil {
			var h *policy.HushedError
			if errors.As(err, &h) {
				p.Error = h.Full.Error()
			} else {
				p.Error = err.Error()
			}
		}
		m := tested(rule, res, err)
		p.Matched = &m
		p.Reads = engine.ReadsOf(rule, req)
	}
	p.Request = req.Snapshot()
	p.Note = "evaluated as a new client from 203.0.113.10 without a TLS fingerprint; rules see the whole body here, live only its first limits.buffer_body bytes"
	return p, nil
}

// parseRawRequest reads a pasted HTTP/1.x request: request line, headers,
// and everything after the blank line as the body, whatever
// Content-Length says. Lines may end in LF or CRLF.
func parseRawRequest(raw string) (*engine.Request, []byte, error) {
	raw = strings.TrimLeft(raw, "\r\n\t ")
	head, data := raw, ""
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 && (strings.Index(raw, "\n\n") < 0 || i < strings.Index(raw, "\n\n")) {
		head, data = raw[:i], raw[i+4:]
	} else if i := strings.Index(raw, "\n\n"); i >= 0 {
		head, data = raw[:i], raw[i+2:]
	}
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(head + "\r\n\r\n")))
	line, err := tp.ReadLine()
	if err != nil {
		return nil, nil, errors.New("paste a request: request line, headers, a blank line, the body")
	}
	method, rest, ok1 := strings.Cut(line, " ")
	target, proto, ok2 := strings.Cut(rest, " ")
	if !ok1 || !ok2 || method == "" || !strings.HasPrefix(proto, "HTTP/") {
		return nil, nil, fmt.Errorf("not a request line: %q (want e.g. POST /upload.php HTTP/1.1)", short(line, 80))
	}
	mh, err := tp.ReadMIMEHeader()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("headers: %w", err)
	}
	req := &engine.Request{ID: "probe", DryRun: true, Time: time.Now().UTC(), ClientIP: "203.0.113.10", Method: method,
		Scheme: "http", Proto: proto, Headers: map[string]string{}}
	for k, v := range mh {
		req.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	if u, ok := strings.CutPrefix(target, "https://"); ok {
		req.Scheme, target = "https", u
	} else if u, ok := strings.CutPrefix(target, "http://"); ok {
		target = u
	}
	if !strings.HasPrefix(target, "/") { // absolute form: the host comes first
		host, path, _ := strings.Cut(target, "/")
		req.Headers["host"], target = host, "/"+path
	}
	req.Host = req.Headers["host"]
	req.Path, req.Query, _ = strings.Cut(target, "?")
	b := []byte(data)
	if len(b) > 0 && strings.Contains(strings.ToLower(req.Header("transfer-encoding")), "chunked") {
		if d, err := io.ReadAll(httputil.NewChunkedReader(bytes.NewReader(b))); err == nil {
			b = d
		}
	}
	return req, b, nil
}

func short(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// rulesTest serves POST /api/rules/test for the dashboard. It changes
// nothing, but one test may read the event logs of a week, so only one
// runs at a time.
func (a *API) rulesTest(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") ||
		(r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
		writeErr(w, http.StatusForbidden, "same-origin JSON requests only")
		return
	}
	var t RuleTest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&t); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if !a.testing.CompareAndSwap(false, true) {
		writeErr(w, http.StatusTooManyRequests, "another rule test is running; try again in a moment")
		return
	}
	defer a.testing.Store(false)

	var rule engine.Rule
	if strings.TrimSpace(t.Rule) != "" {
		var err error
		if rule, err = a.compileTestRule(t.Kind, t.Rule); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "the rule does not compile: "+err.Error())
			return
		}
	}
	if strings.TrimSpace(t.Request) != "" {
		p, err := a.probe(t.Request, rule, t.Status)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, RuleTestResult{Probe: p, Warnings: policy.Warnings(rule)})
		return
	}
	if rule == nil {
		writeErr(w, http.StatusBadRequest, "paste a rule, a request, or both")
		return
	}
	since, err := parseSince(t.Since)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if t.Samples <= 0 || t.Samples > 200 {
		t.Samples = 50
	}
	writeJSON(w, http.StatusOK, RuleTestResult{TestResult: a.testRule(r.Context(), rule, since, t.Samples), Warnings: policy.HistoryWarnings(rule)})
}
