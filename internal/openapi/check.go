package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
)

// Request is what Check looks at.
type Request struct {
	Method string
	// Path is the decoded, normalized path, relative to the spec's base
	// path.
	Path string
	// Segments, when set, are the path's segments, each decoded on its own
	// (Bound.Segments): an encoded "/" stays inside its segment, as a path
	// parameter takes it. Without them Path is split at its slashes.
	Segments []string
	Query    url.Values
	// Header returns a header's value by its lowercase name.
	Header func(name string) (string, bool)
	// ContentType is the Content-Type header.
	ContentType string
	// HasBody says the request has a body; Body is all of it, decoded,
	// when BodyKnown.
	HasBody   bool
	BodyKnown bool
	Body      []byte
	// SkipBody: the body is not there to look at (a reverse proxy's
	// question); only the path and the parameters are checked.
	SkipBody bool
}

// Result is what a request does differently from the spec.
type Result struct {
	// Operation is the operation the request is for: its operationId, or
	// "GET /pets/{id}".
	Operation string
	// Template is the document's path the request matched ("/pets/{id}").
	Template string
	// Unknown is "path" when no path in the spec matches, "method" when the
	// path has no operation for the method; then nothing else is checked.
	Unknown string
	// Violations are what the parameters and the body do otherwise than
	// the operation says, as "query.limit: must be an integer".
	Violations []string
	// BodyUnchecked: the operation describes the body, but tempeh did not
	// have all of it to check (larger than max_body, say).
	BodyUnchecked bool
}

// Check checks a request against the spec.
func (s *Spec) Check(r *Request) Result {
	parts := r.Segments
	if parts == nil {
		parts = strings.Split(strings.Trim(r.Path, "/"), "/")
	}
	it, pathVals := s.match(parts)
	if it == nil {
		return Result{Unknown: "path"}
	}
	op := it.ops[r.Method]
	if op == nil && r.Method == "HEAD" {
		op = it.ops["GET"]
	}
	if op == nil {
		if r.Method == "OPTIONS" { // a CORS preflight for an operation on the path
			return Result{Operation: "OPTIONS " + clip(it.template, 200), Template: it.template}
		}
		return Result{Unknown: "method"}
	}
	res := Result{Operation: op.Name, Template: it.template}
	v := &validator{request: true}
	for _, p := range op.params {
		raw, present := paramValues(p, r, pathVals)
		if !present {
			if p.required {
				v.fail(p.in+"."+clip(p.name, 64), "is required")
			}
			continue
		}
		if p.schema == nil {
			continue
		}
		if len(raw) == 1 && raw[0] == "" && p.allowEmpty {
			continue
		}
		x, ok := paramValue(p, raw)
		if ok {
			v.check(p.schema, x, p.in+"."+clip(p.name, 64))
		}
	}
	res.BodyUnchecked = s.checkBody(v, op, r)
	if v.tooMuch {
		v.out = append(v.out, "body: too large or nested too deep to check against its schema")
	}
	res.Violations = v.out
	return res
}

func paramValues(p *param, r *Request, pathVals map[string]string) ([]string, bool) {
	switch p.in {
	case "path":
		s, ok := pathVals[p.name]
		return []string{s}, ok
	case "query":
		l, ok := r.Query[p.name]
		if !ok && p.style == "deepObject" {
			for k := range r.Query {
				if strings.HasPrefix(k, p.name+"[") {
					return nil, true
				}
			}
		}
		return l, ok
	case "header":
		if r.Header == nil {
			return nil, false
		}
		s, ok := r.Header(p.name)
		return []string{s}, ok
	}
	return nil, true // cookies are not checked
}

// paramValue turns a parameter's strings into the JSON value its schema
// describes: numbers and booleans from their text, arrays split by the
// parameter's style. Objects are not checked (false).
func paramValue(p *param, raw []string) (any, bool) {
	sc := p.schema
	if sc.types&tObject != 0 || p.style == "deepObject" {
		return nil, false
	}
	if sc.types&tArray == 0 {
		if len(raw) == 0 {
			return nil, false
		}
		return coerce(raw[0], sc), true
	}
	var parts []string
	if p.explode && (p.style == "form" || p.style == "") {
		parts = raw
	} else {
		sep := map[string]string{"spaceDelimited": " ", "pipeDelimited": "|"}[p.style]
		if sep == "" {
			sep = ","
		}
		for _, s := range raw {
			if s != "" {
				parts = append(parts, strings.Split(s, sep)...)
			}
		}
	}
	if len(parts) > 1000 {
		parts = parts[:1000]
	}
	items := sc.items
	if items == nil {
		items = anything
	}
	out := make([]any, len(parts))
	for i, s := range parts {
		out[i] = coerce(s, items)
	}
	return out, true
}

// coerce reads a parameter's text as the type its schema asks for, if it
// is one; otherwise it stays a string, and the schema says what is wrong.
func coerce(s string, sc *schema) any {
	t := sc.types
	for _, a := range sc.allOf { // a $ref in 3.1, or allOf naming the type
		t |= a.types
	}
	if t&(tInteger|tNumber) != 0 && isJSONNumber(s) {
		return json.Number(s)
	}
	if t&tBool != 0 && (s == "true" || s == "false") {
		return s == "true"
	}
	if t&tNull != 0 && s == "null" && t&tString == 0 {
		return nil
	}
	return s
}

// isJSONNumber reports whether s is a number as JSON writes one.
func isJSONNumber(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	if _, err := strconv.ParseFloat(s, 64); err != nil && !errors.Is(err, strconv.ErrRange) {
		return false
	}
	return json.Valid([]byte(s)) && s[0] != '"' && s[0] != '[' && s[0] != '{' && s != "true" && s != "false" && s != "null"
}

// checkBody checks the body against the operation's request body. It
// reports true when the body has a schema tempeh could not check.
func (s *Spec) checkBody(v *validator, op *Operation, r *Request) bool {
	b := op.body
	if r.SkipBody {
		return false
	}
	if !r.HasBody {
		if b != nil && b.required {
			v.fail("body", "is required")
		}
		return false
	}
	if b == nil {
		v.fail("body", "is sent, but the operation takes none")
		return false
	}
	if len(b.media) == 0 {
		return false
	}
	mt := mediaType(r.ContentType)
	var md *media
	for i := range b.media {
		if mediaMatch(b.media[i].typ, mt) {
			md = &b.media[i]
			break
		}
	}
	if md == nil {
		accepted := make([]string, 0, len(b.media))
		for _, m := range b.media {
			accepted = append(accepted, m.typ)
		}
		if mt == "" {
			v.fail("body", "has no Content-Type; it takes "+clip(strings.Join(accepted, ", "), 120))
		} else {
			v.fail("body", "is "+clip(mt, 64)+"; it takes "+clip(strings.Join(accepted, ", "), 120))
		}
		return false
	}
	if md.schema == nil || md.schema == anything {
		return false
	}
	var x any
	switch {
	case isJSON(mt):
		if !r.BodyKnown {
			return true
		}
		d := json.NewDecoder(bytes.NewReader(r.Body))
		d.UseNumber()
		if err := d.Decode(&x); err != nil {
			v.fail("body", "is not valid JSON")
			return false
		}
		if _, err := d.Token(); err != io.EOF {
			v.fail("body", "is not valid JSON (more after the value)")
			return false
		}
	case mt == "application/x-www-form-urlencoded":
		if !r.BodyKnown {
			return true
		}
		q, err := url.ParseQuery(string(r.Body))
		if err != nil {
			v.fail("body", "is not a valid form")
			return false
		}
		x = formObject(q, md.schema)
	default:
		return false // multipart, XML, files: the type is all that is checked
	}
	v.check(md.schema, x, "body")
	return false
}

// formObject reads form fields as the object a schema describes.
func formObject(q url.Values, sc *schema) map[string]any {
	props := sc.props
	if props == nil {
		for _, a := range sc.allOf {
			if a.props != nil {
				props = a.props
			}
		}
	}
	out := make(map[string]any, len(q))
	for k, vals := range q {
		ps := props[k]
		if ps == nil {
			ps = anything
		}
		if ps.types&tArray != 0 {
			p := &param{style: "form", explode: true, schema: ps}
			out[k], _ = paramValue(p, vals)
			continue
		}
		out[k] = coerce(vals[0], ps)
	}
	return out
}

func isJSON(mt string) bool {
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// mediaMatch reports whether a request's media type is one a range in the
// document covers.
func mediaMatch(rng, mt string) bool {
	switch {
	case rng == "*/*":
		return true
	case mt == "":
		return false
	case strings.HasSuffix(rng, "/*"):
		return strings.HasPrefix(mt, strings.TrimSuffix(rng, "*"))
	}
	return rng == mt
}
