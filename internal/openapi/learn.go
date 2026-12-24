package openapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What one API learns at most: endpoints, and per endpoint the query
// parameters and content types; per object in a body, its properties.
const (
	maxEndpoints  = 1000
	maxParams     = 50
	maxTypes      = 8
	maxProps      = 64
	maxShapeDepth = 8
	maxLearnBody  = 64 << 10
)

// learner learns the endpoints an API's clients use, from the requests its
// upstream answered with 2xx or 3xx: method and path template, parameters,
// the shape of bodies. It lives in memory, per worker.
type learner struct {
	mu      sync.Mutex
	eps     map[string]*learned
	dropped int64 // requests to endpoints beyond maxEndpoints
	since   time.Time
}

type learned struct {
	method, template, operation string
	inDoc                       bool
	calls, withBody             int64
	status                      [6]int64 // by hundreds: [2] is 2xx
	first, last                 time.Time
	params                      map[string]*shape // path parameters of a template tempeh made
	query                       map[string]*shape
	types                       map[string]int64
	body                        *shape
	bodies                      int64 // bodies whose shape was learned
}

func newLearner() *learner { return &learner{eps: map[string]*learned{}} }

// Seen is a request the upstream answered, to learn from.
type Seen struct {
	Method string
	// Path is relative to the API's base path, Route the same with its ids
	// collapsed (/items/:id), as package cost writes it.
	Path, Route string
	// Result is the check against the API's document (nil without one).
	Result      *Result
	Query       url.Values
	ContentType string
	HasBody     bool
	BodyKnown   bool
	Body        []byte // decoded
	Status      int
	Time        time.Time
}

var idParam = regexp.MustCompile(`\{[^/}]*\}`)

// Learn learns from a request to the API b is for. Only answers below 400
// count: what a scanner guesses mostly gets 404.
func (s *Set) Learn(b *Bound, o *Seen) {
	if b == nil || b.lrn == nil || o.Status < 100 || o.Status >= 400 || strings.HasPrefix(b.Path, "\x00") {
		return
	}
	tmpl, op, inDoc := "", "", false
	if r := o.Result; r != nil && r.Unknown == "" && r.Template != "" {
		tmpl, op, inDoc = r.Template, r.Operation, true
		if strings.HasPrefix(op, "OPTIONS ") && o.Method == "OPTIONS" {
			op = ""
		}
	} else {
		if strings.HasSuffix(o.Route, "…") || len(o.Route) > 512 || strings.ContainsAny(o.Route, "{}") {
			return // too long to be an endpoint, or braces a template would misread
		}
		tmpl = templateOf(o.Route)
	}
	method := o.Method
	if method == "HEAD" && inDoc {
		method = "GET"
	}
	l := b.lrn
	l.mu.Lock()
	defer l.mu.Unlock()
	key := method + " " + tmpl
	e := l.eps[key]
	if e == nil {
		if len(l.eps) >= maxEndpoints {
			l.dropped++
			return
		}
		e = &learned{method: method, template: tmpl, operation: op, inDoc: inDoc, first: o.Time,
			query: map[string]*shape{}, types: map[string]int64{}}
		l.eps[key] = e
		if l.since.IsZero() || o.Time.Before(l.since) {
			l.since = o.Time
		}
	}
	if o.Result != nil {
		e.inDoc, e.operation = inDoc, op // as the document has it now
	}
	e.calls++
	e.status[o.Status/100]++
	e.last = o.Time
	if !inDoc {
		e.learnParams(tmpl, o.Path)
	}
	for name, vals := range o.Query {
		q := e.query[name]
		if q == nil {
			if len(e.query) >= maxParams || len(name) > 64 {
				continue
			}
			q = &shape{}
			e.query[name] = q
		}
		budget := 64
		for _, v := range vals[:min(len(vals), 8)] {
			q.add(textValue(v), 0, &budget)
		}
		if len(vals) > 1 {
			q.repeated = true
		}
	}
	if !o.HasBody {
		return
	}
	e.withBody++
	mt := mediaType(o.ContentType)
	if mt == "" || len(mt) > 80 {
		mt = "application/octet-stream"
	}
	if _, ok := e.types[mt]; ok || len(e.types) < maxTypes {
		e.types[mt]++
	}
	// The shape of every body at first, then of one in 50.
	if !o.BodyKnown || len(o.Body) > maxLearnBody || e.bodies >= 200 && e.withBody%50 != 0 {
		return
	}
	var x any
	switch {
	case isJSON(mt):
		d := json.NewDecoder(bytes.NewReader(o.Body))
		d.UseNumber()
		if d.Decode(&x) != nil {
			return
		}
	case mt == "application/x-www-form-urlencoded":
		q, err := url.ParseQuery(string(o.Body))
		if err != nil {
			return
		}
		m := make(map[string]any, len(q))
		for k, v := range q {
			m[k] = textValue(v[0])
		}
		x = m
	default:
		return
	}
	if e.body == nil {
		e.body = &shape{}
	}
	budget := 4000
	e.body.add(x, 0, &budget)
	e.bodies++
}

// templateOf turns a route with collapsed ids (/items/:id/parts/:id) into
// a path template (/items/{id}/parts/{id2}).
func templateOf(route string) string {
	n := 0
	segs := strings.Split(route, "/")
	for i, s := range segs {
		if s == ":id" {
			if n++; n == 1 {
				segs[i] = "{id}"
			} else {
				segs[i] = "{id" + strconv.Itoa(n) + "}"
			}
		}
	}
	return strings.Join(segs, "/")
}

// learnParams learns the values of the path parameters in a template
// tempeh made.
func (e *learned) learnParams(tmpl, p string) {
	ts := strings.Split(strings.Trim(tmpl, "/"), "/")
	ps := strings.Split(strings.Trim(p, "/"), "/")
	for i, t := range ts {
		if i >= len(ps) || !idParam.MatchString(t) || t != idParam.FindString(t) {
			continue
		}
		if e.params == nil {
			e.params = map[string]*shape{}
		}
		name := strings.Trim(t, "{}")
		sh := e.params[name]
		if sh == nil {
			sh = &shape{}
			e.params[name] = sh
		}
		budget := 4
		sh.add(textValue(ps[i]), 0, &budget)
	}
}

// textValue reads a parameter's text as the JSON value it most likely is.
func textValue(s string) any {
	switch {
	case s == "true" || s == "false":
		return s == "true"
	case s != "" && len(s) <= 18 && strings.Trim(s, "0123456789") == "" && (s == "0" || s[0] != '0'):
		return json.Number(s)
	}
	return s
}

// shape is what tempeh learned of a value: the JSON types it had, an
// object's properties and how often each was there, an array's items, a
// string's format.
type shape struct {
	n        int64 // times seen
	types    int
	objects  int64 // times it was an object
	props    map[string]*shape
	items    *shape
	format   string // a format every string had, so far
	noFormat bool   // strings without a common format
	repeated bool   // a query parameter given more than once
}

func (sh *shape) add(x any, depth int, budget *int) {
	if *budget--; *budget < 0 || depth > maxShapeDepth {
		return
	}
	sh.n++
	t := typeOf(x)
	sh.types |= t
	switch x := x.(type) {
	case string:
		sh.learnFormat(x)
	case map[string]any:
		sh.objects++
		if sh.props == nil {
			sh.props = map[string]*shape{}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := sh.props[k]
			if p == nil {
				if len(sh.props) >= maxProps || len(k) > 64 {
					continue
				}
				p = &shape{}
				sh.props[k] = p
			}
			p.add(x[k], depth+1, budget)
		}
	case []any:
		if sh.items == nil {
			sh.items = &shape{}
		}
		for _, it := range x[:min(len(x), 20)] {
			sh.items.add(it, depth+1, budget)
		}
	}
}

var formats = []struct {
	name string
	re   *regexp.Regexp
}{
	{"uuid", regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)},
	{"date-time", regexp.MustCompile(`^\d{4}-\d\d-\d\d[Tt ]\d\d:\d\d:\d\d(\.\d+)?([Zz]|[+-]\d\d:\d\d)$`)},
	{"date", regexp.MustCompile(`^\d{4}-\d\d-\d\d$`)},
	{"email", regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)},
	{"uri", regexp.MustCompile(`^https?://\S+$`)},
}

func (sh *shape) learnFormat(s string) {
	if sh.noFormat {
		return
	}
	if sh.format != "" {
		for _, f := range formats {
			if f.name == sh.format {
				if !f.re.MatchString(s) {
					sh.format, sh.noFormat = "", true
				}
				return
			}
		}
	}
	for _, f := range formats {
		if f.re.MatchString(s) {
			sh.format = f.name
			return
		}
	}
	sh.noFormat = true
}

// schema writes what was learned as a JSON Schema. A property is required
// when every one of at least five objects had it.
func (sh *shape) schema() map[string]any {
	out := map[string]any{}
	if sh == nil {
		return out
	}
	var types []string
	t := sh.types
	if t&tInteger != 0 && t&tNumber != 0 {
		t &^= tInteger
	}
	for _, n := range []struct {
		bit  int
		name string
	}{{tObject, "object"}, {tArray, "array"}, {tString, "string"}, {tInteger, "integer"},
		{tNumber, "number"}, {tBool, "boolean"}, {tNull, "null"}} {
		if t&n.bit != 0 {
			types = append(types, n.name)
		}
	}
	switch len(types) {
	case 0:
	case 1:
		out["type"] = types[0]
	default:
		out["type"] = types
	}
	if t&tString != 0 && sh.format != "" && !sh.noFormat {
		out["format"] = sh.format
	}
	if len(sh.props) > 0 {
		props := map[string]any{}
		var req []string
		for k, p := range sh.props {
			props[k] = p.schema()
			if sh.objects >= 5 && p.n >= sh.objects {
				req = append(req, k)
			}
		}
		out["properties"] = props
		if len(req) > 0 {
			sort.Strings(req)
			out["required"] = req
		}
	}
	if sh.items != nil && sh.items.n > 0 {
		out["items"] = sh.items.schema()
	}
	return out
}

// Endpoint is an endpoint an API's clients used.
type Endpoint struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	// Operation is its operationId in the document, if it is in it.
	Operation  string           `json:"operation,omitempty"`
	InDocument bool             `json:"in_document"`
	Calls      int64            `json:"calls"`
	Statuses   map[string]int64 `json:"statuses"`
	First      time.Time        `json:"first"`
	Last       time.Time        `json:"last"`
	Query      []string         `json:"query,omitempty"`
	Types      []string         `json:"types,omitempty"`
	Fields     []string         `json:"fields,omitempty"` // the body's top-level properties
}

// Endpoints lists what an API learned, by path and method.
func (s *Set) Endpoints(name string) ([]Endpoint, bool) {
	l, api, ok := s.learnerOf(name)
	if !ok {
		return nil, false
	}
	s.mu.Lock()
	skip := api.uncheckedTemplate()
	s.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Endpoint, 0, len(l.eps))
	for _, e := range l.eps {
		if skip(e.template) {
			continue // learned before the path was made unchecked
		}
		ep := Endpoint{Method: e.method, Path: e.template, Operation: e.operation, InDocument: e.inDoc,
			Calls: e.calls, Statuses: map[string]int64{}, First: e.first, Last: e.last}
		for i, n := range e.status {
			if n > 0 {
				ep.Statuses[strconv.Itoa(i)+"xx"] = n
			}
		}
		for k := range e.query {
			ep.Query = append(ep.Query, k)
		}
		sort.Strings(ep.Query)
		for k := range e.types {
			ep.Types = append(ep.Types, k)
		}
		sort.Strings(ep.Types)
		if e.body != nil {
			for k := range e.body.props {
				ep.Fields = append(ep.Fields, k)
			}
			sort.Strings(ep.Fields)
		}
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return methodRank(out[i].Method) < methodRank(out[j].Method)
	})
	return out, true
}

func methodRank(m string) int {
	if i := slices.Index(methods, strings.ToLower(m)); i >= 0 {
		return i
	}
	return len(methods)
}

// learnerOf is what every worker learned of an API (see view).
func (s *Set) learnerOf(name string) (*learner, *entry, bool) {
	if s == nil {
		return nil, nil, false
	}
	return s.view(name)
}

// Draft writes what an API learned as an OpenAPI 3.1 document: a start
// for an API without one, or what its document lacks.
func (s *Set) Draft(name string, now time.Time) ([]byte, bool) {
	l, e, ok := s.learnerOf(name)
	if !ok {
		return nil, false
	}
	s.mu.Lock()
	base := e.api.Base
	if base == "" && e.spec != nil {
		base = e.spec.Base
	}
	skip := e.uncheckedTemplate()
	s.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	var calls int64
	paths := map[string]any{}
	for _, e := range l.eps {
		if skip(e.template) {
			continue
		}
		calls += e.calls
		item, _ := paths[e.template].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[e.template] = item
		}
		item[strings.ToLower(e.method)] = e.operationDoc()
	}
	desc := "Learned by tempeh from the requests its upstream answered with 2xx or 3xx"
	if calls > 0 {
		desc += fmt.Sprintf(", %d of them since %s", calls, l.since.UTC().Format(time.RFC3339))
	}
	desc += ". Check it before you rely on it: it holds what clients sent, not what the API takes."
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": name, "version": now.UTC().Format("2006-01-02"), "description": desc},
		"paths":   paths,
	}
	if base != "" {
		doc["servers"] = []any{map[string]any{"url": base}}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, false
	}
	return out, true
}

func (e *learned) operationDoc() map[string]any {
	op := map[string]any{}
	if e.operation != "" && !strings.Contains(e.operation, " ") {
		op["operationId"] = e.operation
	}
	if !e.inDoc {
		op["x-tempeh-undocumented"] = true
	}
	var params []any
	for _, name := range idParam.FindAllString(e.template, -1) {
		name = strings.Trim(name, "{}")
		sc := map[string]any{"type": "string"}
		if sh := e.params[name]; sh != nil {
			sc = sh.schema()
		}
		params = append(params, map[string]any{"name": name, "in": "path", "required": true, "schema": sc})
	}
	names := make([]string, 0, len(e.query))
	for k := range e.query {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		q := e.query[k]
		sc := q.schema()
		p := map[string]any{"name": k, "in": "query", "schema": sc}
		if q.repeated {
			p["schema"] = map[string]any{"type": "array", "items": sc}
		}
		if e.calls >= 5 && q.n >= e.calls {
			p["required"] = true
		}
		params = append(params, p)
	}
	if len(params) > 0 {
		op["parameters"] = params
	}
	if e.withBody > 0 {
		content := map[string]any{}
		for t := range e.types {
			m := map[string]any{}
			if e.body != nil && (isJSON(t) || t == "application/x-www-form-urlencoded") {
				m["schema"] = e.body.schema()
			}
			content[t] = m
		}
		op["requestBody"] = map[string]any{"required": e.withBody >= e.calls && e.calls >= 5, "content": content}
	}
	responses := map[string]any{}
	for i, n := range e.status {
		if n > 0 {
			responses[strconv.Itoa(i)+"XX"] = map[string]any{"description": fmt.Sprintf("%d seen", n)}
		}
	}
	op["responses"] = responses
	return op
}

// counts says how many endpoints were learned, how many of them are not
// in the document, and how many requests went beyond maxEndpoints.
func (l *learner) counts(skip func(string) bool) (learned, undocumented int, dropped int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.eps {
		if skip(e.template) {
			continue // learned before the path was made unchecked
		}
		learned++
		if !e.inDoc {
			undocumented++
		}
	}
	return learned, undocumented, l.dropped
}
