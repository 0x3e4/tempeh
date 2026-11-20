package lookup

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/intel"
)

// Answer is what a service said of an address, as rules read it: each
// field of its definition, typed, with its zero value when the answer
// lacked it. Found is false for "nothing known" (a 404).
type Answer struct {
	Found  bool           `json:"found"`
	Values map[string]any `json:"values"`
	// Misfits are the fields the answer had in another shape than the
	// definition says: a sign the service changed its answers.
	Misfits []string `json:"misfits,omitempty"`
}

// Zero is the answer with every field at its zero value: what rules see
// before a lookup, or for an address the service never saw.
func Zero(fields []intel.Field) Answer {
	a := Answer{Values: make(map[string]any, len(fields))}
	for _, f := range fields {
		a.Values[f.Name] = zeroOf(f)
	}
	return a
}

func zeroOf(f intel.Field) any {
	switch f.Type {
	case "bool":
		return false
	case "int", "count":
		return int64(0)
	case "float":
		return float64(0)
	case "list":
		if f.Items == "int" {
			return []int64{}
		}
		return []string{}
	}
	return ""
}

// ErrNoFields: an answer that holds none of the fields a definition names
// is no answer: the service changed, or answered something else. It is not
// kept.
var ErrNoFields = errors.New("the answer holds none of the definition's fields: has the service's API changed?")

// Read reads a JSON answer as fields says. Strings lose control, bidi and
// zero-width characters and are cut to max_len; one that holds key (an
// echo of the request) is left empty.
func Read(fields []intel.Field, body []byte, key string) (Answer, error) {
	a := Zero(fields)
	a.Found = true
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return Answer{}, errors.New("the answer is not JSON")
	}
	if _, ok := doc.(map[string]any); !ok {
		return Answer{}, errors.New("the answer is not a JSON object")
	}
	present := 0
	for _, f := range fields {
		raw, ok := at(doc, f.From)
		if !ok || raw == nil {
			continue
		}
		present++
		v, ok := convert(f, raw, key)
		if !ok {
			a.Misfits = append(a.Misfits, f.Name)
			continue
		}
		a.Values[f.Name] = v
	}
	if present == 0 {
		return Answer{}, ErrNoFields
	}
	return a, nil
}

// at is the value at a dotted path.
func at(v any, path string) (any, bool) {
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, true
}

func convert(f intel.Field, raw any, key string) (any, bool) {
	switch f.Type {
	case "bool":
		b, ok := raw.(bool) // only JSON's own: "false" or 0 is no answer
		return b, ok
	case "int":
		n, ok := raw.(json.Number)
		if !ok {
			return nil, false
		}
		i, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil || !inRange(f, float64(i)) {
			return nil, false
		}
		return i, true
	case "float":
		n, ok := raw.(json.Number)
		if !ok {
			return nil, false
		}
		x, err := n.Float64()
		if err != nil || math.IsNaN(x) || math.IsInf(x, 0) || !inRange(f, x) {
			return nil, false
		}
		return x, true
	case "string":
		s, ok := raw.(string)
		if !ok {
			return nil, false
		}
		s = clean(s, f.MaxLen, key)
		if len(f.Enum) > 0 && s != "" {
			for _, e := range f.Enum {
				if strings.EqualFold(s, e) {
					return e, true
				}
			}
			return nil, false
		}
		return s, true
	case "count":
		l, ok := raw.([]any)
		if !ok {
			return nil, false
		}
		return int64(len(l)), true
	case "list":
		l, ok := raw.([]any)
		if !ok {
			return nil, false
		}
		if f.Items == "int" {
			out := []int64{}
			for _, e := range l {
				n, ok := e.(json.Number)
				i, err := strconv.ParseInt(string(n), 10, 64)
				if !ok || err != nil {
					return nil, false
				}
				if len(out) < f.MaxItems {
					out = append(out, i)
				}
			}
			return out, true
		}
		out := []string{}
		for _, e := range l {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			if s = clean(s, f.MaxLen, key); s != "" && len(out) < f.MaxItems {
				out = append(out, s)
			}
		}
		return out, true
	}
	return nil, false
}

func inRange(f intel.Field, x float64) bool {
	return (f.Min == nil || x >= *f.Min) && (f.Max == nil || x <= *f.Max)
}

// clean is what a third party wrote, as tempeh shows and ships it: no
// control, bidi or zero-width characters, no line separators, valid UTF-8,
// at most max bytes; empty if it holds the key.
func clean(s string, max int, key string) string {
	if key != "" && strings.Contains(s, key) {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0:
			return -1
		case unicode.Is(unicode.Bidi_Control, r), r == 0x200b, r == 0x200c, r == 0x200d, r == 0x2060, r == 0xfeff,
			r == 0x2028, r == 0x2029:
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}
