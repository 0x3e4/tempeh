package confedit

import (
	"fmt"
	"strings"
)

// A section is one top-level setting of tempeh.yaml as text: the comment
// lines right above its key, the key and all it holds. A snapshot keeps the
// file whole; a restore puts a section of it back as it was written there,
// comments and all, instead of a value written anew.

// TopKeys lists the top-level settings of a file, in its order.
func TopKeys(src []byte) ([]string, error) {
	d, err := Parse(src)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(d.root.Content)/2)
	for i := 0; i+1 < len(d.root.Content); i += 2 {
		out = append(out, d.root.Content[i].Value)
	}
	return out, nil
}

// Section is the text of the top-level setting key in src, unindented,
// ending in a line break; false when src has none.
func Section(src []byte, key string) (string, bool, error) {
	d, err := Parse(src)
	if err != nil {
		return "", false, err
	}
	s, ok := d.section(key)
	if !ok {
		return "", false, nil
	}
	indent := d.root.Content[0].Column - 1
	lines := make([]string, 0, s.to-s.from)
	for _, l := range d.lines[s.from:s.to] {
		if len(l)-len(strings.TrimLeft(l, " ")) >= indent {
			l = l[indent:]
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n") + "\n", true, nil
}

// section is the lines of the top-level key with the comment lines right
// above it. Those above the first key are the file's own (what it is, who
// keeps it): no setting's, and a restore of the first leaves them.
func (d *Doc) section(key string) (span, bool) {
	i := keyIndex(d.root, key)
	if i < 0 {
		return span{}, false
	}
	s := d.children(d.root, len(d.lines))[i/2]
	if i > 0 {
		s.from = d.headStart(s.from, d.root.Content[i].Column-1)
	}
	return s, true
}

// SetSection makes the top-level setting key what text (a Section) holds,
// written as it is there: in place of the key and the comment lines above
// it, or after the last setting. Checked as every edit is: the file after
// it holds what it held before, with this one setting changed.
func (d *Doc) SetSection(key, text string) error {
	sec, err := Parse([]byte(text))
	if err != nil {
		return fmt.Errorf("the section of %s: %w", key, err)
	}
	if len(sec.root.Content) != 2 || sec.root.Content[0].Value != key {
		return fmt.Errorf("the section holds more or other than %s", key)
	}
	if err := checkPath([]string{key}); err != nil {
		return err
	}
	var v any
	if _, err := sec.Get([]string{key}, &v); err != nil {
		return err
	}
	return d.guard(func(m map[string]any) (map[string]any, error) { return setIn(m, []string{key}, v) },
		func() error { return d.setSection(key, sec) })
}

func (d *Doc) setSection(key string, sec *Doc) error {
	indent := ""
	if len(d.root.Content) > 0 {
		indent = strings.Repeat(" ", d.root.Content[0].Column-1)
	}
	from := sec.root.Content[0].Column - 1 // a section is written unindented, but one by hand may not be
	lines := make([]string, len(sec.lines))
	for j, l := range sec.lines {
		if l == "" {
			continue
		}
		if len(l)-len(strings.TrimLeft(l, " ")) >= from {
			l = l[from:]
		}
		lines[j] = indent + l
	}
	if s, ok := d.section(key); ok {
		return d.replace(s, lines)
	}
	at := len(d.lines)
	if n := len(d.root.Content); n > 0 {
		ch := d.children(d.root, len(d.lines))
		at = ch[len(ch)-1].to
	}
	if at > 0 && strings.TrimSpace(d.lines[at-1]) != "" {
		lines = append([]string{""}, lines...) // a blank line before a new top-level setting
	}
	return d.replace(span{at, at}, lines)
}
