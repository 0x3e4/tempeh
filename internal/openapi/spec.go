// Package openapi checks requests against an API's OpenAPI description: is
// the endpoint in it, do the parameters and the body match what it says.
// It reads OpenAPI 3.0 and 3.1 in JSON or YAML, with only the standard
// library and the YAML parser tempeh.yaml already uses.
package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxSize bounds an OpenAPI document.
const MaxSize = 16 << 20

// maxOperations bounds the operations one document may have.
const maxOperations = 20_000

// Spec is a loaded OpenAPI document, ready to check requests against.
type Spec struct {
	Title   string
	Version string // the API's version (info.version)
	OpenAPI string // 3.0.3, 3.1.0, ...
	// Base is the path its paths are relative to: the path of its first
	// server's URL ("/api" for https://example.com/api), or "".
	Base string

	paths      []*pathItem
	operations int
}

// Operations is how many operations the document describes.
func (s *Spec) Operations() int { return s.operations }

type pathItem struct {
	template string
	segs     []segment
	literals int // segments without a parameter
	ops      map[string]*Operation
}

// segment is one part of a path template: a literal, or a pattern for one
// with parameters ("{id}", "{name}.json").
type segment struct {
	lit    string
	re     *regexp.Regexp
	params []string
}

// Operation is one method on one path.
type Operation struct {
	// Name is the operationId, or "GET /pets/{id}".
	Name     string
	Method   string
	Template string
	params   []*param
	body     *requestBody
}

type param struct {
	name, in   string
	required   bool
	allowEmpty bool
	explode    bool
	style      string
	schema     *schema // nil: not checked (content instead of schema)
}

type requestBody struct {
	required bool
	media    []media // in the order the document lists them, most specific first
}

type media struct {
	typ    string // "application/json", "application/*", "*/*"
	schema *schema
}

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// Load reads an OpenAPI 3 document.
func Load(data []byte) (*Spec, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("larger than %d MB", MaxSize>>20)
	}
	doc, err := decode(data)
	if err != nil {
		return nil, err
	}
	v, _ := doc["openapi"].(string)
	switch {
	case v == "" && doc["swagger"] != nil:
		return nil, errors.New("Swagger 2.0 is not read: convert it to OpenAPI 3")
	case !strings.HasPrefix(v, "3."):
		return nil, errors.New("not an OpenAPI 3 document (no openapi: 3.x)")
	}
	c := &compiler{root: doc, v30: strings.HasPrefix(v, "3.0"), byRef: map[string]*schema{}}
	s := &Spec{OpenAPI: v}
	if info, ok := doc["info"].(map[string]any); ok {
		s.Title, _ = info["title"].(string)
		s.Version, _ = info["version"].(string)
	}
	s.Base = basePath(doc)
	paths, _ := doc["paths"].(map[string]any)
	for tmpl, raw := range paths {
		item, ok := follow(doc, raw).(map[string]any)
		if !ok || !strings.HasPrefix(tmpl, "/") {
			continue
		}
		p := &pathItem{template: tmpl, ops: map[string]*Operation{}}
		if p.segs, err = segments(tmpl); err != nil {
			return nil, fmt.Errorf("paths: %q: %w", tmpl, err)
		}
		for _, sg := range p.segs {
			if sg.re == nil {
				p.literals++
			}
		}
		shared := c.params(nil, item["parameters"])
		for _, m := range methods {
			o, ok := item[m].(map[string]any)
			if !ok {
				continue
			}
			if s.operations++; s.operations > maxOperations {
				return nil, fmt.Errorf("more than %d operations", maxOperations)
			}
			op := &Operation{Method: strings.ToUpper(m), Template: tmpl}
			if id, ok := o["operationId"].(string); ok && id != "" {
				op.Name = clip(id, 128)
			} else {
				op.Name = op.Method + " " + clip(tmpl, 200)
			}
			op.params = c.params(shared, o["parameters"])
			op.body = c.body(o["requestBody"])
			p.ops[op.Method] = op
		}
		s.paths = append(s.paths, p)
	}
	// Most specific first: literal segments beat parameters, left to right.
	sort.SliceStable(s.paths, func(i, j int) bool { return before(s.paths[i], s.paths[j]) })
	return s, nil
}

// decode reads JSON, or YAML into the same shapes JSON gives: string keys,
// numbers as json.Number.
func decode(data []byte) (map[string]any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if t := bytes.TrimSpace(data); len(t) > 0 && t[0] == '{' {
		var doc map[string]any
		d := json.NewDecoder(bytes.NewReader(t))
		d.UseNumber()
		if err := d.Decode(&doc); err != nil {
			return nil, fmt.Errorf("JSON: %w", err)
		}
		return doc, nil
	}
	var n yaml.Node
	if err := yaml.Unmarshal(data, &n); err != nil {
		return nil, fmt.Errorf("YAML: %w", err)
	}
	// Nodes, aliases expanded: about what the text holds without them. A
	// YAML bomb (aliases of aliases) stops here.
	budget := len(data)/2 + 10_000
	v, err := fromYAML(&n, 0, &budget)
	if err != nil {
		return nil, err
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON or YAML object")
	}
	return doc, nil
}

func fromYAML(n *yaml.Node, depth int, budget *int) (any, error) {
	if *budget--; *budget < 0 {
		return nil, errors.New("YAML: too many nodes (aliases expanded)")
	}
	if depth > 256 {
		return nil, errors.New("YAML: nested too deep")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return fromYAML(n.Content[0], depth+1, budget)
	case yaml.AliasNode:
		return fromYAML(n.Alias, depth+1, budget)
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			v, err := fromYAML(n.Content[i+1], depth+1, budget)
			if err != nil {
				return nil, err
			}
			m[n.Content[i].Value] = v // keys as written: 200, not 200.0
		}
		return m, nil
	case yaml.SequenceNode:
		l := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := fromYAML(c, depth+1, budget)
			if err != nil {
				return nil, err
			}
			l = append(l, v)
		}
		return l, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!null":
			return nil, nil
		case "!!bool":
			var b bool
			if err := n.Decode(&b); err != nil {
				return nil, err
			}
			return b, nil
		case "!!int", "!!float":
			var f any
			if err := n.Decode(&f); err != nil {
				return nil, err
			}
			b, err := json.Marshal(f)
			if err != nil { // .inf, .nan
				return n.Value, nil
			}
			return json.Number(b), nil
		}
		return n.Value, nil
	}
	return nil, nil
}

// basePath is the path of the first server's URL, without a trailing "/".
func basePath(doc map[string]any) string {
	servers, _ := doc["servers"].([]any)
	if len(servers) == 0 {
		return ""
	}
	sv, _ := servers[0].(map[string]any)
	raw, _ := sv["url"].(string)
	// Server variables: their defaults stand in ({basePath} -> /v1).
	if vars, ok := sv["variables"].(map[string]any); ok {
		for name, v := range vars {
			if vm, ok := v.(map[string]any); ok {
				if d, ok := vm["default"].(string); ok {
					raw = strings.ReplaceAll(raw, "{"+name+"}", d)
				}
			}
		}
	}
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(u.Path, "{") {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

// follow resolves a Reference Object, a few times over.
func follow(doc map[string]any, v any) any {
	for range 8 {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		r, ok := m["$ref"].(string)
		if !ok {
			return v
		}
		if v, ok = resolve(doc, r); !ok {
			return nil
		}
	}
	return nil
}

func (c *compiler) params(shared []*param, raw any) []*param {
	out := append([]*param{}, shared...)
	l, _ := raw.([]any)
	for _, x := range l {
		m, ok := follow(c.root, x).(map[string]any)
		if !ok {
			continue
		}
		p := &param{}
		p.name, _ = m["name"].(string)
		p.in, _ = m["in"].(string)
		if p.name == "" || p.in == "" {
			continue
		}
		if p.in == "header" {
			p.name = strings.ToLower(p.name)
			switch p.name {
			case "accept", "content-type", "authorization": // the spec says to ignore them
				continue
			}
		}
		p.required = m["required"] == true || p.in == "path"
		p.allowEmpty = m["allowEmptyValue"] == true
		p.style, _ = m["style"].(string)
		if p.style == "" {
			p.style = map[string]string{"query": "form", "cookie": "form"}[p.in]
			if p.style == "" {
				p.style = "simple"
			}
		}
		p.explode = p.style == "form"
		if e, ok := m["explode"].(bool); ok {
			p.explode = e
		}
		if sc, ok := m["schema"]; ok {
			p.schema = c.compile(sc)
		}
		// One with the same name and location replaces the path's.
		replaced := false
		for i, q := range out {
			if q.name == p.name && q.in == p.in {
				out[i], replaced = p, true
			}
		}
		if !replaced {
			out = append(out, p)
		}
	}
	return out
}

func (c *compiler) body(raw any) *requestBody {
	m, ok := follow(c.root, raw).(map[string]any)
	if !ok {
		return nil
	}
	b := &requestBody{required: m["required"] == true}
	content, _ := m["content"].(map[string]any)
	types := make([]string, 0, len(content))
	for t := range content {
		types = append(types, t)
	}
	// Exact types before ranges, so application/json wins over */*.
	sort.Slice(types, func(i, j int) bool {
		wi, wj := strings.Count(types[i], "*"), strings.Count(types[j], "*")
		if wi != wj {
			return wi < wj
		}
		return types[i] < types[j]
	})
	for _, t := range types {
		md := media{typ: mediaType(t)}
		if mm, ok := content[t].(map[string]any); ok {
			if sc, ok := mm["schema"]; ok {
				md.schema = c.compile(sc)
			}
		}
		b.media = append(b.media, md)
	}
	return b
}

// mediaType is a Content-Type without its parameters, lowercase.
func mediaType(t string) string {
	t, _, _ = strings.Cut(t, ";")
	return strings.ToLower(strings.TrimSpace(t))
}

// segments splits a path template.
func segments(tmpl string) ([]segment, error) {
	var out []segment
	for _, part := range strings.Split(strings.Trim(tmpl, "/"), "/") {
		if !strings.Contains(part, "{") {
			out = append(out, segment{lit: part})
			continue
		}
		var re strings.Builder
		var params []string
		re.WriteString("^")
		rest := part
		for {
			i := strings.IndexByte(rest, '{')
			if i < 0 {
				re.WriteString(regexp.QuoteMeta(rest))
				break
			}
			j := strings.IndexByte(rest[i:], '}')
			if j < 0 {
				return nil, errors.New("a { without }")
			}
			re.WriteString(regexp.QuoteMeta(rest[:i]))
			re.WriteString("(.+?)")
			params = append(params, rest[i+1:i+j])
			rest = rest[i+j+1:]
		}
		re.WriteString("$")
		r, err := regexp.Compile(re.String())
		if err != nil {
			return nil, err
		}
		out = append(out, segment{re: r, params: params})
	}
	return out, nil
}

func before(a, b *pathItem) bool {
	for i := 0; i < len(a.segs) && i < len(b.segs); i++ {
		la, lb := a.segs[i].re == nil, b.segs[i].re == nil
		if la != lb {
			return la
		}
	}
	if a.literals != b.literals {
		return a.literals > b.literals
	}
	return a.template < b.template
}

// locate finds the operation a learned endpoint is, by its method and path
// template, whatever the parameters are called there: a parameter that
// stands for an id ({id}) is the document's parameter in that place. It
// returns what to call the endpoint, and whether the document has it.
func (s *Spec) locate(method, template string) (m, t, operation string, ok bool) {
	parts := strings.Split(strings.Trim(template, "/"), "/")
	for _, it := range s.paths {
		if it.template != template && !it.covers(parts) {
			continue
		}
		op := it.ops[method]
		if op == nil && method == "HEAD" {
			op = it.ops["GET"]
		}
		switch {
		case op != nil:
			return op.Method, it.template, op.Name, true
		case method == "OPTIONS": // a CORS preflight for an operation on the path
			return method, it.template, "", true
		}
		return method, template, "", false
	}
	return method, template, "", false
}

// covers says whether a learned template, in segments, lies on it's path.
func (it *pathItem) covers(parts []string) bool {
	if len(it.segs) != len(parts) {
		return false
	}
	for i, sg := range it.segs {
		if sg.re == nil {
			if sg.lit != parts[i] {
				return false
			}
			continue
		}
		if sample := idParam.ReplaceAllString(parts[i], "0"); sample == "" || !sg.re.MatchString(sample) {
			return false
		}
	}
	return true
}

// match finds the path item for a path (relative to Base, in segments) and
// its path parameters.
func (s *Spec) match(parts []string) (*pathItem, map[string]string) {
	for _, it := range s.paths {
		if len(it.segs) != len(parts) {
			continue
		}
		vals := map[string]string{}
		ok := true
		for i, sg := range it.segs {
			if sg.re == nil {
				if sg.lit != parts[i] {
					ok = false
					break
				}
				continue
			}
			m := sg.re.FindStringSubmatch(parts[i])
			if m == nil || parts[i] == "" {
				ok = false
				break
			}
			for k, name := range sg.params {
				vals[name] = m[k+1]
			}
		}
		if ok {
			return it, vals
		}
	}
	return nil, nil
}
