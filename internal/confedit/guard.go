package confedit

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrOddFile means an edit would have changed more than it was asked to:
// the file uses YAML the line-based edit cannot place safely (tags,
// values indented less than their key, and the like). Nothing changed.
var ErrOddFile = errors.New("the change would touch more of tempeh.yaml than the one setting; change it by hand")

// Each edit is checked the same way: the whole document after it must hold
// exactly what it held before with this one change made, compared as
// data. Whatever the file looks like, an edit is precise or refused.

// Set gives path the value v, keeping the style of what was there: a flow
// list stays one line ([a, b]) while it fits. A missing key is added at
// the end of its mapping, missing mappings on the way with it; an empty
// one on the way (pages: with nothing, or {}) becomes a block mapping.
func (d *Doc) Set(path []string, v any) error {
	return d.guard(func(m map[string]any) (map[string]any, error) { return setIn(m, path, v) },
		func() error { return d.set(path, v) })
}

// Delete takes path's key out, with the comment lines right above it; a
// mapping left without keys stays as {}.
func (d *Doc) Delete(path []string) error {
	return d.guard(func(m map[string]any) (map[string]any, error) { return deleteIn(m, path), nil },
		func() error { return d.del(path) })
}

// Append adds item at the end of the list at path, making the list when
// there is none. A flow list stays one line while it fits.
func (d *Doc) Append(path []string, item any) error {
	return d.guard(func(m map[string]any) (map[string]any, error) {
		var list []any
		if found, err := getIn(m, path); err != nil {
			return nil, err
		} else if found != nil {
			l, ok := found.([]any)
			if !ok {
				return nil, fmt.Errorf("%s is not a list", strings.Join(path, "."))
			}
			list = l
		}
		return setIn(m, path, append(append([]any{}, list...), item))
	}, func() error { return d.appendTo(path, item) })
}

// Remove takes the items of the list at path that match out, each with
// the comment lines right above it, and says how many went.
func (d *Doc) Remove(path []string, match func(item *yaml.Node) bool) (int, error) {
	var keep []any
	n := 0
	if node, _ := d.at(path); node != nil && node.Kind == yaml.SequenceNode {
		for _, c := range node.Content {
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
	}
	if n == 0 {
		return 0, nil
	}
	if keep == nil {
		keep = []any{}
	}
	err := d.guard(func(m map[string]any) (map[string]any, error) { return setIn(m, path, keep) },
		func() error { _, err := d.remove(path, match); return err })
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ReplaceItem writes the one item of the list at path that match takes as
// item, in its place: ErrNoItem when none does, ErrItems when several do.
func (d *Doc) ReplaceItem(path []string, match func(item *yaml.Node) bool, item any) error {
	var list []any
	if node, _ := d.at(path); node != nil && node.Kind == yaml.SequenceNode {
		for _, c := range node.Content {
			var v any
			if err := c.Decode(&v); err != nil {
				return err
			}
			if match(c) {
				v = item
			}
			list = append(list, v)
		}
	}
	return d.guard(func(m map[string]any) (map[string]any, error) { return setIn(m, path, list) },
		func() error { return d.replaceItem(path, match, item) })
}

// guard runs edit on the text and checks the result against want applied
// to the data before it; on any difference the text goes back as it was.
func (d *Doc) guard(want func(map[string]any) (map[string]any, error), edit func() error) error {
	saved := *d
	saved.lines = append([]string(nil), d.lines...)
	before, err := data(d.Bytes())
	if err != nil {
		return err
	}
	expect, err := want(before)
	if err != nil {
		return err
	}
	if err := edit(); err != nil {
		*d = saved
		return err
	}
	after, err := data(d.Bytes())
	if err != nil || !same(after, expect) {
		*d = saved
		return ErrOddFile
	}
	return nil
}

// data is a document as plain values.
func data(src []byte) (map[string]any, error) {
	m := map[string]any{}
	if err := yaml.Unmarshal(src, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// same compares two documents as YAML reads them back: a value tempeh
// writes (an int, a struct) and the same value read from text are equal.
func same(a, b map[string]any) bool {
	x, err1 := normal(a)
	y, err2 := normal(b)
	return err1 == nil && err2 == nil && reflect.DeepEqual(x, y)
}

func normal(v any) (any, error) {
	b, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	err = yaml.Unmarshal(b, &out)
	return out, err
}

func getIn(m map[string]any, path []string) (any, error) {
	var cur any = m
	for _, k := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, nil
		}
		cur, ok = mm[k]
		if !ok {
			return nil, nil
		}
	}
	return cur, nil
}

// setIn sets path in a copy of m, making the mappings on the way; an empty
// value on the way becomes a mapping, anything else is an error.
func setIn(m map[string]any, path []string, v any) (map[string]any, error) {
	out := copyMap(m)
	cur := out
	for i, k := range path[:len(path)-1] {
		switch next := cur[k].(type) {
		case map[string]any:
			c := copyMap(next)
			cur[k] = c
			cur = c
		case nil:
			c := map[string]any{}
			cur[k] = c
			cur = c
		default:
			return nil, fmt.Errorf("%s is not a mapping", strings.Join(path[:i+1], "."))
		}
	}
	cur[path[len(path)-1]] = v
	return out, nil
}

// deleteIn takes path out of a copy of m; a mapping left empty stays, as
// {}.
func deleteIn(m map[string]any, path []string) map[string]any {
	out := copyMap(m)
	cur := out
	for _, k := range path[:len(path)-1] {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return out
		}
		c := copyMap(next)
		cur[k] = c
		cur = c
	}
	delete(cur, path[len(path)-1])
	return out
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
