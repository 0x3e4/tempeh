package lookup

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/intel"
)

// KeyPrefix starts every name a lookup ships and is searched under:
// lookup_<id> for the marker (found or not_found), lookup_<id>_<field> for
// each field. No other field tempeh ships starts with it.
const KeyPrefix = "lookup_"

// Defs are the lookups of the definitions, as rules, shipped logs, the
// search and older decisions read their answers (engine.SetLookups),
// sorted by id.
func Defs(reg *intel.Registry) []engine.LookupDef {
	var out []engine.LookupDef
	for _, p := range reg.Providers() {
		if p.Lookup == nil {
			continue
		}
		d := engine.LookupDef{ID: p.ID, Title: p.Title, Key: KeyPrefix + p.ID, Page: p.Lookup.Page}
		for _, f := range p.Lookup.Fields {
			lf := fieldOf(f)
			lf.Key = d.Key + "_" + f.Name
			d.Fields = append(d.Fields, lf)
		}
		out = append(out, d)
	}
	return out
}

func fieldOf(f intel.Field) engine.LookupField {
	return engine.LookupField{Name: f.Name, Type: f.Type, Items: f.Items, Enum: f.Enum, MaxLen: f.MaxLen, MaxItems: f.MaxItems, Note: f.Note}
}

// Normalize is values as fields have them: each field in its type, cleaned
// and cut to its limits, or at its zero value; nothing the fields do not
// name. It takes an answer however it came back: from Redis or a log
// record's JSON (float64, []any), Elasticsearch (json.Number) or Graylog,
// whose GELF fields are strings ("true", "22,80"). values is not changed.
func Normalize(fields []engine.LookupField, values map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		v, ok := Retype(f, values[f.Name])
		if !ok {
			v = f.Zero()
		}
		out[f.Name] = v
	}
	return out
}

// Retype is v in f's type, if it can be read as one.
func Retype(f engine.LookupField, v any) (any, bool) {
	switch f.Type {
	case "bool":
		switch x := v.(type) {
		case bool:
			return x, true
		case string:
			if x == "true" || x == "false" {
				return x == "true", true
			}
		}
	case "int", "count":
		if x, ok := number(v); ok && x == math.Trunc(x) && math.Abs(x) < 1<<53 {
			return int64(x), true
		}
	case "float":
		if x, ok := number(v); ok {
			return x, true
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		s = clean(s, maxOr(f.MaxLen, 64), "")
		if len(f.Enum) > 0 && s != "" {
			for _, e := range f.Enum {
				if strings.EqualFold(s, e) {
					return e, true
				}
			}
			return nil, false
		}
		return s, true
	case "list":
		items, ok := listOf(v)
		if !ok {
			return nil, false
		}
		limit := maxOr(f.MaxItems, 16)
		if f.Items == "int" {
			out := []int64{}
			for _, e := range items {
				if x, ok := number(e); ok && x == math.Trunc(x) && math.Abs(x) < 1<<53 && len(out) < limit {
					out = append(out, int64(x))
				}
			}
			return out, true
		}
		out := []string{}
		for _, e := range items {
			if s, ok := e.(string); ok {
				if s = clean(s, maxOr(f.MaxLen, 64), ""); s != "" && len(out) < limit {
					out = append(out, s)
				}
			}
		}
		return out, true
	}
	return nil, false
}

func maxOr(n, def int) int {
	if n > 0 {
		return n
	}
	return def
}

// number reads a finite number from any of the forms JSON and log systems
// give one in.
func number(v any) (float64, bool) {
	var x float64
	switch n := v.(type) {
	case int64:
		x = float64(n)
	case int:
		x = float64(n)
	case float64:
		x = n
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return 0, false
		}
		x = f
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		x = f
	default:
		return 0, false
	}
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0, false
	}
	return x, true
}

// listOf reads a list from JSON ([]any), tempeh's own types, or a string:
// a JSON array, or GELF's items joined by commas.
func listOf(v any) ([]any, bool) {
	switch l := v.(type) {
	case []any:
		return l, true
	case []string:
		out := make([]any, len(l))
		for i, s := range l {
			out[i] = s
		}
		return out, true
	case []int64:
		out := make([]any, len(l))
		for i, n := range l {
			out[i] = n
		}
		return out, true
	case string:
		s := strings.TrimSpace(l)
		if s == "" {
			return []any{}, true
		}
		if strings.HasPrefix(s, "[") {
			var out []any
			if json.Unmarshal([]byte(s), &out) == nil {
				return out, true
			}
			// not one: GELF's items, the first of them starting with [
		}
		parts := strings.Split(s, ",")
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out, true
	}
	return nil, false
}

// Present is the values fields name that are there and can be read in
// their types, each cleaned and cut to its limits; the others are left
// out, not set to zero. An answer read back from a log record is so: a
// field it lacks (a definition changed since), or holds in another type,
// is not one the service gave, and the search does not find it there.
func Present(fields []engine.LookupField, values map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		v, has := values[f.Name]
		if !has {
			continue
		}
		if r, ok := Retype(f, v); ok {
			out[f.Name] = r
		}
	}
	return out
}
