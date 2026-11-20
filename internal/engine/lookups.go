package engine

import (
	"maps"
	"sync/atomic"
)

// Looked is what a service said of an address, as its definition's fields
// have it (internal/lookup reads it). Found is false for an address the
// service knows nothing of.
type Looked struct {
	Found  bool           `json:"found"`
	Values map[string]any `json:"values"`
}

// LookupDef is a service's lookup as everything after the answer sees it:
// rules, shipped logs, the search and older decisions read back from a log
// system. internal/lookup makes them from the definitions (lookup.Defs).
type LookupDef struct {
	ID    string
	Title string
	// Key is the name its marker ships under: lookup_<id>, found or
	// not_found.
	Key    string
	Page   string // the address's page at the service, with {ip}
	Fields []LookupField
}

// LookupField is one field of a lookup's answer.
type LookupField struct {
	Name string
	// Key is the name it ships and is searched under: lookup_<id>_<name>.
	Key      string
	Type     string // bool, int, float, string, list or count
	Items    string // a list's: "" (strings) or int
	Enum     []string
	MaxLen   int
	MaxItems int
	Note     string
}

// Zero is the field's value before the service was asked.
func (f LookupField) Zero() any {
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

// lookups is the definitions in effect, sorted by id, and for rules each
// service's fields at their zero values.
type lookups struct {
	defs  []LookupDef
	zeros map[string]map[string]any
}

var lookupDefs atomic.Pointer[lookups]

// SetLookups names the services with a lookup, as the configuration has
// them now (a start or a reload). Rules read client.lookups.<id>.<field>,
// with known (looked up) and found (the service knew the address); a
// service not asked yet is there too, all zero, so a rule never fails on
// it.
func SetLookups(defs []LookupDef) {
	l := &lookups{defs: defs, zeros: make(map[string]map[string]any, len(defs))}
	for _, d := range defs {
		z := make(map[string]any, len(d.Fields)+2)
		for _, f := range d.Fields {
			z[f.Name] = f.Zero()
		}
		z["known"], z["found"] = false, false
		l.zeros[d.ID] = z
	}
	lookupDefs.Store(l)
}

// LookupDefs are the lookups in effect, sorted by id. The slice is shared:
// read it, never change it.
func LookupDefs() []LookupDef {
	if l := lookupDefs.Load(); l != nil {
		return l.defs
	}
	return nil
}

func lookupVars(have map[string]Looked) map[string]any {
	l := lookupDefs.Load()
	if l == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(l.zeros))
	for id, z := range l.zeros {
		lk, ok := have[id]
		if !ok {
			out[id] = z
			continue
		}
		m := maps.Clone(z)
		for k, v := range lk.Values {
			if _, defined := z[k]; defined && k != "known" && k != "found" {
				m[k] = v
			}
		}
		m["known"], m["found"] = true, lk.Found
		out[id] = m
	}
	return out
}
