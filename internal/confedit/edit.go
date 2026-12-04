// Package confedit changes tempeh.yaml the way a person would: it finds
// the one key or list item a change is about and rewrites those lines
// only, so every comment, blank line and setting around it stays as it
// was, byte for byte. The configuration is never written back whole: what
// tempeh holds in memory has values from the environment (tokens, the
// Redis address) that do not belong in the file.
package confedit

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Doc is a YAML document as text, with its tree to find things in.
type Doc struct {
	lines []string // without their line ends
	eol   string   // "\n", or "\r\n" when the file uses it
	root  *yaml.Node
}

// Parse reads a YAML document: a mapping at the top, or nothing.
func Parse(src []byte) (*Doc, error) {
	d := &Doc{eol: "\n"}
	if bytes.Contains(src, []byte("\r\n")) {
		d.eol = "\r\n"
	}
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	if text != "" {
		d.lines = strings.Split(text, "\n")
	}
	var n yaml.Node
	if err := yaml.Unmarshal(src, &n); err != nil {
		return nil, err
	}
	switch {
	case n.Kind == 0:
		d.root = &yaml.Node{Kind: yaml.MappingNode}
	case n.Kind == yaml.DocumentNode && len(n.Content) == 1 && n.Content[0].Kind == yaml.MappingNode:
		d.root = n.Content[0]
	case n.Kind == yaml.DocumentNode && len(n.Content) == 1 && n.Content[0].Tag == "!!null" && d.onlyComments():
		// Comments and nothing else: the settings start after them.
		d.root = &yaml.Node{Kind: yaml.MappingNode}
	default:
		return nil, errors.New("the file is not a mapping of settings")
	}
	if d.root.Style&yaml.FlowStyle != 0 {
		return nil, errors.New("the file is one flow mapping ({...}); tempeh edits block mappings only")
	}
	if err := d.plainKeys(d.root); err != nil {
		return nil, err
	}
	return d, nil
}

// onlyComments reports whether the file holds comments, blank lines and
// document markers only.
func (d *Doc) onlyComments() bool {
	for _, l := range d.lines {
		t := strings.TrimSpace(l)
		if t != "" && t != "---" && t != "..." && !strings.HasPrefix(t, "#") {
			return false
		}
	}
	return true
}

// plainKeys refuses what the line-based edits cannot place: a key that is
// not a plain scalar at the start of its line (after spaces, or the dash
// of a list item), as YAML's ? key syntax writes them, and aliases.
func (d *Doc) plainKeys(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		return errors.New("the file uses aliases (*name): tempeh edits files without them")
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i].Value; seen[k] {
				return fmt.Errorf("line %d: %s is there twice", n.Content[i].Line, k)
			} else {
				seen[k] = true
			}
		}
	}
	if n.Kind == yaml.MappingNode && n.Style&yaml.FlowStyle == 0 {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Line < 1 || k.Line > len(d.lines) {
				return fmt.Errorf("line %d: a key tempeh cannot edit (only plain ones)", k.Line)
			}
			l := d.lines[k.Line-1]
			if k.Column-1 > len(l) || strings.Trim(l[:k.Column-1], " -") != "" {
				return fmt.Errorf("line %d: a key tempeh cannot edit (? keys are not supported)", k.Line)
			}
		}
	}
	for _, c := range n.Content {
		if err := d.plainKeys(c); err != nil {
			return err
		}
	}
	return nil
}

// Bytes is the document's text, ending in a line break: a block scalar
// last in a file that had none keeps its value only while nothing follows.
func (d *Doc) Bytes() []byte {
	if len(d.lines) == 0 {
		return nil
	}
	return []byte(strings.Join(d.lines, d.eol) + d.eol)
}

// Get decodes the value at path into out; found is false when a key on the
// way is missing.
func (d *Doc) Get(path []string, out any) (found bool, err error) {
	n := d.root
	for _, k := range path {
		i := keyIndex(n, k)
		if i < 0 {
			return false, nil
		}
		n = n.Content[i+1]
	}
	return true, n.Decode(out)
}

// span is a range of lines, [from, to).
type span struct{ from, to int }

// keyIndex is the index of key k in mapping n's Content, or -1.
func keyIndex(n *yaml.Node, k string) int {
	if n == nil || n.Kind != yaml.MappingNode {
		return -1
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == k {
			return i
		}
	}
	return -1
}

// trim takes off a range's last lines while they are blank, or comments
// at the indentation of what follows (they head the next key or item)
// rather than inside the value.
func (d *Doc) trim(s span, indent int) span {
	for s.to > s.from+1 {
		l := d.lines[s.to-1]
		t := strings.TrimLeft(l, " ")
		if t == "" || strings.HasPrefix(t, "#") && len(l)-len(t) <= indent {
			s.to--
			continue
		}
		break
	}
	return s
}

// children lists the lines each entry of a block mapping or sequence takes:
// from its first line (the key, or the item's dash) to where the next one
// starts, or limit, without trailing blank lines and comments that belong
// to what follows.
func (d *Doc) children(n *yaml.Node, limit int) []span {
	var starts []int
	var indent int
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			starts = append(starts, n.Content[i].Line-1)
		}
		if len(n.Content) > 0 {
			indent = n.Content[0].Column - 1
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			starts = append(starts, c.Line-1)
		}
		if len(n.Content) > 0 {
			indent = max(n.Content[0].Column-3, 0) // the dash and its space
		}
	}
	out := make([]span, len(starts))
	for i, s := range starts {
		end := limit
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		out[i] = d.trim(span{s, end}, indent)
	}
	return out
}

// checkPath refuses a path that is empty or has a key no YAML file should
// hold as text: not UTF-8, empty, or with control characters.
func checkPath(path []string) error {
	if len(path) == 0 {
		return errors.New("an empty path")
	}
	for _, k := range path {
		if k == "" || k == "<<" || !utf8.ValidString(k) || strings.ContainsFunc(k, unicode.IsControl) { // << merges mappings in YAML
			return fmt.Errorf("%q is not a key tempeh writes", k)
		}
	}
	return nil
}

// at finds the node at path and the lines its entries may reach; nil
// when a key on the way is missing.
func (d *Doc) at(path []string) (n *yaml.Node, limit int) {
	n, limit = d.root, len(d.lines)
	for _, k := range path {
		if n.Kind != yaml.MappingNode || n.Style&yaml.FlowStyle != 0 {
			return nil, 0
		}
		i := keyIndex(n, k)
		if i < 0 {
			return nil, 0
		}
		limit = d.children(n, limit)[i/2].to
		n = n.Content[i+1]
	}
	return n, limit
}

// nest wraps v in a mapping for each key of rest: a: {b: v}.
func nest(rest []string, v any) any {
	for i := len(rest) - 1; i >= 0; i-- {
		v = map[string]any{rest[i]: v}
	}
	return v
}

// set gives path the value v, keeping the style of what was there: a flow
// list stays one line ([a, b]) while it fits. A missing key is added at
// the end of its mapping, missing mappings on the way with it; an empty
// one on the way (pages: with nothing, or {}) becomes a block mapping.
func (d *Doc) set(path []string, v any) error {
	if err := checkPath(path); err != nil {
		return err
	}
	for depth := 0; depth < len(path)-1; depth++ {
		n, _ := d.at(path[:depth+1])
		switch {
		case n == nil:
			return d.setKey(path[:depth+1], nest(path[depth+1:], v))
		case n.Kind == yaml.MappingNode && n.Style&yaml.FlowStyle == 0 && len(n.Content) > 0:
			continue
		case n.Kind == yaml.MappingNode, n.Kind == yaml.ScalarNode && n.Tag == "!!null":
			// Empty, or a flow mapping: written again as a block, with
			// what it held.
			m := map[string]any{}
			if err := n.Decode(&m); err != nil {
				return err
			}
			if m == nil {
				m = map[string]any{}
			}
			return d.setKey(path[:depth+1], merge(m, path[depth+1:], v))
		default:
			return fmt.Errorf("%s is not a mapping", strings.Join(path[:depth+1], "."))
		}
	}
	return d.setKey(path, v)
}

// merge sets rest in m to v, making the mappings on the way.
func merge(m map[string]any, rest []string, v any) map[string]any {
	if len(rest) == 1 {
		m[rest[0]] = v
		return m
	}
	sub, _ := m[rest[0]].(map[string]any)
	if sub == nil {
		sub = map[string]any{}
	}
	m[rest[0]] = merge(sub, rest[1:], v)
	return m
}

// setKey sets the last key of path, whose mapping is there as a block.
func (d *Doc) setKey(path []string, v any) error {
	parent, limit := d.at(path[:len(path)-1])
	if parent == nil || parent.Kind != yaml.MappingNode {
		return fmt.Errorf("%s is not a mapping", strings.Join(path[:len(path)-1], "."))
	}
	k := path[len(path)-1]
	i := keyIndex(parent, k)
	if i < 0 {
		return d.add(parent, limit, k, v)
	}
	key, old := parent.Content[i], parent.Content[i+1]
	s := d.children(parent, limit)[i/2]
	text, err := render(key, old, v, d.keyText(key))
	if err != nil {
		return err
	}
	return d.replace(s, text)
}

// del takes path's key out, with the comment lines right above it.
func (d *Doc) del(path []string) error {
	if err := checkPath(path); err != nil {
		return err
	}
	parent, limit := d.at(path[:len(path)-1])
	i := keyIndex(parent, path[len(path)-1])
	if i < 0 {
		return nil // nothing to take out
	}
	s := d.children(parent, limit)[i/2]
	s.from = d.headStart(s.from, parent.Content[i].Column-1)
	s = d.withBlanks(s, parent.Content[i].Column-1)
	if err := d.replace(s, nil); err != nil {
		return err
	}
	// A mapping left without keys says so, rather than holding nothing.
	if len(path) > 1 {
		if n, _ := d.at(path[:len(path)-1]); n != nil && n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
			return d.setKey(path[:len(path)-1], map[string]any{})
		}
	}
	return nil
}

// appendTo adds item at the end of the list at path, making the list when
// there is none. A flow list stays one line while it fits.
func (d *Doc) appendTo(path []string, item any) error {
	if err := checkPath(path); err != nil {
		return err
	}
	var list []any
	found, err := d.Get(path, &list)
	if err != nil {
		return fmt.Errorf("%s: %w", strings.Join(path, "."), err)
	}
	if !found {
		return d.set(path, []any{item})
	}
	parent, limit := d.at(path[:len(path)-1])
	i := keyIndex(parent, path[len(path)-1])
	seq := parent.Content[i+1]
	if seq.Kind == yaml.ScalarNode && seq.Tag == "!!null" {
		return d.set(path, []any{item}) // the key, with nothing yet
	}
	if seq.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s is not a list", strings.Join(path, "."))
	}
	if seq.Style&yaml.FlowStyle != 0 || len(seq.Content) == 0 {
		return d.set(path, append(list, item))
	}
	// After the last item, at its indentation.
	items := d.children(seq, d.children(parent, limit)[i/2].to)
	last := items[len(items)-1]
	text, err := block(item)
	if err != nil {
		return err
	}
	dash := strings.Repeat(" ", max(seq.Content[0].Column-3, 0))
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	out := make([]string, len(lines))
	for j, l := range lines {
		if j == 0 {
			out[j] = dash + "- " + l
		} else {
			out[j] = dash + "  " + l
		}
	}
	return d.replace(span{last.to, last.to}, out)
}

// remove takes the items of the list at path that match out, each with
// the comment lines right above it.
func (d *Doc) remove(path []string, match func(item *yaml.Node) bool) (int, error) {
	if err := checkPath(path); err != nil {
		return 0, err
	}
	parent, limit := d.at(path[:len(path)-1])
	i := keyIndex(parent, path[len(path)-1])
	if i < 0 {
		return 0, nil
	}
	seq := parent.Content[i+1]
	if seq.Kind == yaml.ScalarNode && seq.Tag == "!!null" {
		return 0, nil
	}
	if seq.Kind != yaml.SequenceNode {
		return 0, fmt.Errorf("%s is not a list", strings.Join(path, "."))
	}
	var keep []any
	n := 0
	for _, c := range seq.Content {
		if match(c) {
			n++
			continue
		}
		var v any
		if err := c.Decode(&v); err != nil {
			return 0, err
		}
		keep = append(keep, v)
	}
	if n == 0 {
		return 0, nil
	}
	if seq.Style&yaml.FlowStyle != 0 {
		if keep == nil {
			keep = []any{}
		}
		return n, d.set(path, keep)
	}
	items := d.children(seq, d.children(parent, limit)[i/2].to)
	indent := max(seq.Content[0].Column-3, 0)
	// From the last, so the earlier lines stay where they are.
	for j := len(seq.Content) - 1; j >= 0; j-- {
		if match(seq.Content[j]) {
			s := items[j]
			s.from = d.headStart(s.from, indent)
			s = d.withBlanks(s, indent)
			if err := d.replaceLines(s, nil); err != nil {
				return 0, err
			}
		}
	}
	// The nodes read before are stale now: their lines moved.
	if err := d.reparse(); err != nil {
		return 0, err
	}
	if keep == nil {
		return n, d.set(path, []any{}) // no items left: an empty list, as it stays valid
	}
	return n, nil
}

// ErrNoItem means no item of the list matched a Replace; ErrItems that more
// than one did, so which one to replace is not clear. Nothing changed.
var (
	ErrNoItem = errors.New("no such item")
	ErrItems  = errors.New("more than one item matches")
)

// replaceItem writes the one item of the list at path that match takes as
// item, where it stands: the order of a list can matter (the first MCP
// endpoint that matches a request wins). The comment lines above the item
// stay; those inside it go with what it held.
func (d *Doc) replaceItem(path []string, match func(item *yaml.Node) bool, item any) error {
	if err := checkPath(path); err != nil {
		return err
	}
	parent, limit := d.at(path[:len(path)-1])
	i := keyIndex(parent, path[len(path)-1])
	if i < 0 {
		return fmt.Errorf("%s: %w", strings.Join(path, "."), ErrNoItem)
	}
	seq := parent.Content[i+1]
	if seq.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: %w", strings.Join(path, "."), ErrNoItem)
	}
	at := -1
	list := make([]any, len(seq.Content))
	for j, c := range seq.Content {
		if match(c) {
			if at >= 0 {
				return fmt.Errorf("%s: %w", strings.Join(path, "."), ErrItems)
			}
			at = j
		}
		if err := c.Decode(&list[j]); err != nil {
			return err
		}
	}
	if at < 0 {
		return fmt.Errorf("%s: %w", strings.Join(path, "."), ErrNoItem)
	}
	if seq.Style&yaml.FlowStyle != 0 {
		list[at] = item
		return d.set(path, list)
	}
	text, err := block(item)
	if err != nil {
		return err
	}
	s := d.children(seq, d.children(parent, limit)[i/2].to)[at]
	dash := strings.Repeat(" ", max(seq.Content[0].Column-3, 0))
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	out := make([]string, len(lines))
	for j, l := range lines {
		if j == 0 {
			out[j] = dash + "- " + l
		} else {
			out[j] = dash + "  " + l
		}
	}
	return d.replace(s, out)
}

// headStart moves from up over the comment lines right above it at its
// indentation: they say what the key or item is.
func (d *Doc) headStart(from, indent int) int {
	for from > 0 {
		l := d.lines[from-1]
		t := strings.TrimLeft(l, " ")
		if !strings.HasPrefix(t, "#") || len(l)-len(t) != indent {
			break
		}
		from--
	}
	return from
}

// withBlanks takes the blank lines after a block that goes with it when
// they only set it apart from its neighbours: when a blank line or the top
// of the file is above it, or what follows is another entry at its level.
// A blank line that sets the next section apart stays.
func (d *Doc) withBlanks(s span, indent int) span {
	end := s.to
	for end < len(d.lines) && strings.TrimSpace(d.lines[end]) == "" {
		end++
	}
	if end == s.to {
		return s
	}
	above := s.from == 0 || strings.TrimSpace(d.lines[s.from-1]) == ""
	next := end < len(d.lines) && len(d.lines[end])-len(strings.TrimLeft(d.lines[end], " ")) >= indent
	if above || next {
		s.to = end
	}
	return s
}

// add puts a new key at the end of mapping n.
func (d *Doc) add(n *yaml.Node, limit int, k string, v any) error {
	indent := ""
	at := 0
	if n == d.root {
		at = len(d.lines)
		if len(n.Content) > 0 {
			ch := d.children(n, limit)
			at = ch[len(ch)-1].to
			// At the column the file's settings start in, which is not
			// always the first.
			indent = strings.Repeat(" ", n.Content[0].Column-1)
		}
	} else {
		if len(n.Content) == 0 {
			return fmt.Errorf("an empty mapping to add %s to", k)
		}
		indent = strings.Repeat(" ", n.Content[0].Column-1)
		ch := d.children(n, limit)
		at = ch[len(ch)-1].to
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Value: k}
	text, err := render(key, nil, v, quoteKey(k))
	if err != nil {
		return err
	}
	for j := range text {
		text[j] = indent + text[j]
	}
	if n == d.root && at > 0 && strings.TrimSpace(d.lines[at-1]) != "" {
		text = append([]string{""}, text...) // a blank line before a new top-level setting
	}
	return d.replace(span{at, at}, text)
}

// keyText is the key as the file writes it (quoted or not).
func (d *Doc) keyText(key *yaml.Node) string {
	l := d.lines[key.Line-1]
	from := key.Column - 1
	if from > len(l) {
		return quoteKey(key.Value)
	}
	rest := l[from:]
	if q := rest[:min(1, len(rest))]; q == "\"" || q == "'" {
		// To the closing quote: a \" inside a double-quoted key is no end.
		for j := 1; j < len(rest); j++ {
			if q == "\"" && rest[j] == 92 {
				j++
				continue
			}
			if rest[j:j+1] == q {
				return rest[:j+1]
			}
		}
		return quoteKey(key.Value)
	}
	if i := strings.Index(rest, ":"); i > 0 {
		return strings.TrimRight(rest[:i], " ")
	}
	return quoteKey(key.Value)
}

func quoteKey(k string) string {
	b, err := yaml.Marshal(k)
	if err != nil {
		return k
	}
	return strings.TrimSuffix(string(b), "\n")
}

func (d *Doc) replace(s span, text []string) error {
	if err := d.replaceLines(s, text); err != nil {
		return err
	}
	return d.reparse()
}

func (d *Doc) replaceLines(s span, text []string) error {
	if s.from < 0 || s.to > len(d.lines) || s.from > s.to {
		return errors.New("confedit: a range outside the file")
	}
	lines := make([]string, 0, len(d.lines)-(s.to-s.from)+len(text))
	lines = append(lines, d.lines[:s.from]...)
	lines = append(lines, text...)
	lines = append(lines, d.lines[s.to:]...)
	d.lines = lines
	return nil
}

func (d *Doc) reparse() error {
	n, err := Parse(d.Bytes())
	if err != nil {
		return fmt.Errorf("confedit: the edit does not parse: %w", err)
	}
	n.eol = d.eol
	*d = *n
	return nil
}

// render writes key and its new value as lines, at the key's indentation
// (the caller indents a new key; a key already there keeps the column of
// its line). The comment on the key's line stays.
func render(key, old *yaml.Node, v any, keyText string) ([]string, error) {
	var n yaml.Node
	if err := n.Encode(v); err != nil {
		return nil, err
	}
	comment := ""
	if old != nil {
		if c := old.LineComment; c != "" {
			comment = "  " + c
		} else if c := key.LineComment; c != "" {
			comment = "  " + c
		}
	}
	indent := ""
	if key.Column > 1 {
		indent = strings.Repeat(" ", key.Column-1)
	}
	head := indent + keyText + ":"
	switch {
	case n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "\n") && (strings.TrimSpace(n.Value) != n.Value || strings.Contains(n.Value, "\n\n")):
		// Blank lines at either end of a block scalar can be lost at the
		// end of a file or a section: a quoted string keeps them.
		n.Style = yaml.DoubleQuotedStyle
		s, err := inline(&n)
		if err != nil {
			return nil, err
		}
		return []string{head + " " + s + comment}, nil
	case n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "\n"):
		// A block scalar: its indicator on the key line, the text under it.
		text, err := block(&n)
		if err != nil {
			return nil, err
		}
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		out := []string{head + " " + lines[0] + comment}
		for _, l := range lines[1:] {
			out = append(out, indent+l)
		}
		return out, nil
	case n.Kind == yaml.ScalarNode:
		s, err := inline(&n)
		if err != nil {
			return nil, err
		}
		return []string{head + " " + s + comment}, nil
	case (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) && len(n.Content) == 0:
		empty := "[]"
		if n.Kind == yaml.MappingNode {
			empty = "{}"
		}
		return []string{head + " " + empty + comment}, nil
	case n.Kind == yaml.SequenceNode && old != nil && old.Style&yaml.FlowStyle != 0 && scalars(&n):
		n.Style = yaml.FlowStyle
		s, err := inline(&n)
		if err != nil {
			return nil, err
		}
		if len(head)+1+len(s) <= 100 {
			return []string{head + " " + s + comment}, nil
		}
		n.Style = 0
	}
	text, err := block(&n)
	if err != nil {
		return nil, err
	}
	out := []string{head + comment}
	for _, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if l == "" {
			out = append(out, "")
			continue
		}
		out = append(out, indent+"  "+l)
	}
	return out, nil
}

func scalars(n *yaml.Node) bool {
	for _, c := range n.Content {
		if c.Kind != yaml.ScalarNode || strings.Contains(c.Value, "\n") {
			return false
		}
	}
	return true
}

func inline(n *yaml.Node) (string, error) {
	b, err := yaml.Marshal(n)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

// block is v in block style, two spaces a level.
func block(v any) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	enc.Close()
	return buf.String(), nil
}

// Equal reports whether the value at path decodes to what v encodes to.
func (d *Doc) Equal(path []string, v any) bool {
	var got, want any
	if found, err := d.Get(path, &got); err != nil || !found {
		return false
	}
	b, err := yaml.Marshal(v)
	if err != nil || yaml.Unmarshal(b, &want) != nil {
		return false
	}
	return reflect.DeepEqual(got, want)
}
