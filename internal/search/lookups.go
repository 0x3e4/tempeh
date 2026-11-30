package search

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	lk "github.com/0x3e4/tempeh/internal/lookup"
)

// Fields for other services' lookups, as log shipping names them:
// lookup_<id> (found or not_found) and lookup_<id>_<field>. They come from
// the definitions in effect (engine.LookupDefs), so a reload brings new
// ones. A client a service did not ask has none of its fields, and one it
// did not find has only the first: lookup_abuseipdb_score:0 never matches
// a client AbuseIPDB was not asked about.

// lookupTable is the lookup fields of one set of definitions.
type lookupTable struct {
	from   *engine.LookupDef // the definitions it was made from (their first)
	n      int
	byName map[string]*Field
	names  []string
	nums   []string
}

var lookupFields atomic.Pointer[lookupTable]

// lookupTableNow is the table for the definitions in effect, made anew
// when they changed.
func lookupTableNow() *lookupTable {
	defs := engine.LookupDefs()
	var first *engine.LookupDef
	if len(defs) > 0 {
		first = &defs[0]
	}
	if t := lookupFields.Load(); t != nil && t.from == first && t.n == len(defs) {
		return t
	}
	t := &lookupTable{from: first, n: len(defs), byName: map[string]*Field{}}
	for _, d := range defs {
		t.add(markerField(d))
		for _, f := range d.Fields {
			fl := lookupField(d.ID, f)
			t.add(fl)
			if fl.kind == numberField {
				t.nums = append(t.nums, fl.Name)
			}
		}
	}
	lookupFields.Store(t)
	return t
}

func (t *lookupTable) add(f *Field) {
	if t.byName[f.Name] != nil || byName[f.Name] != nil {
		return // cannot be: lookup ids are letters and digits, and no other field starts with lookup_
	}
	t.byName[f.Name] = f
	t.names = append(t.names, f.Name)
}

// LookupNames lists the lookup fields of the definitions in effect.
func LookupNames() []string { return lookupTableNow().names }

func markerField(d engine.LookupDef) *Field {
	id := d.ID
	return &Field{Name: d.Key, held: true, canon: strings.ToLower, text: one(func(e *events.Event) string {
		l, ok := e.Request.Client.Lookups[id]
		switch {
		case !ok:
			return ""
		case l.Found:
			return "found"
		}
		return "not_found"
	})}
}

// lookupField is one field: bools, numbers and a string with an enum are
// held (a log system has them whole and can be asked for them); free text
// and lists are not (log systems compare text with case, and hold a list
// as an array, or in GELF as the items joined by commas).
func lookupField(id string, f engine.LookupField) *Field {
	value := func(e *events.Event) (any, bool) {
		l, ok := e.Request.Client.Lookups[id]
		if !ok || !l.Found {
			return nil, false
		}
		return lk.Retype(f, l.Values[f.Name])
	}
	fl := &Field{Name: f.Key}
	switch f.Type {
	case "bool":
		fl.kind, fl.held = boolField, true
		fl.text = one(func(e *events.Event) string {
			if v, ok := value(e); ok {
				return strconv.FormatBool(v.(bool))
			}
			return ""
		})
	case "int", "count", "float":
		// A float is not asked of a log system: an index that mapped it as
		// a 32-bit float rounds it, and a range there could miss what the
		// search finds here.
		fl.kind, fl.held = numberField, f.Type != "float"
		fl.num = func(e *events.Event) (float64, bool) {
			v, ok := value(e)
			switch x := v.(type) {
			case int64:
				return float64(x), ok
			case float64:
				return x, ok
			}
			return 0, false
		}
	case "string":
		fl.held = len(f.Enum) > 0
		if fl.held {
			enum := f.Enum
			fl.canon = func(s string) string {
				for _, e := range enum {
					if strings.EqualFold(s, e) {
						return e
					}
				}
				return s
			}
		}
		fl.text = one(func(e *events.Event) string {
			if v, ok := value(e); ok {
				return v.(string)
			}
			return ""
		})
	case "list":
		fl.text = func(e *events.Event) []string {
			v, _ := value(e)
			switch x := v.(type) {
			case []string:
				return x
			case []int64:
				out := make([]string, len(x))
				for i, n := range x {
					out[i] = strconv.FormatInt(n, 10)
				}
				return out
			}
			return nil
		}
	}
	return fl
}

// notAField says so, and what the fields are: lookup fields as one line
// per service rather than each of them.
func notAField(name string) error {
	for _, p := range headerPrefixes {
		if strings.HasPrefix(strings.ToLower(name), p) {
			return fmt.Errorf("%s is not a field: name a header after the dot, such as headers.x-forwarded-for", name)
		}
	}
	if strings.HasPrefix(strings.ToLower(name), lk.KeyPrefix) {
		var ids []string
		for _, d := range engine.LookupDefs() {
			ids = append(ids, d.Key+"_*")
		}
		if len(ids) == 0 {
			return fmt.Errorf("%s is not a field: no service has a lookup", name)
		}
		return fmt.Errorf("%s is not a field: no service with a lookup defines it (%s)", name, strings.Join(ids, ", "))
	}
	all := append(Names(), "headers.<name>")
	for _, d := range engine.LookupDefs() {
		all = append(all, d.Key, d.Key+"_*")
	}
	return fmt.Errorf("%s is not a field; the fields: %s", name, strings.Join(all, ", "))
}
