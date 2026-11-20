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

// lookupZeros holds, for every service with a lookup, its fields at their
// zero values: what rules see of a service before it was asked.
var lookupZeros atomic.Pointer[map[string]map[string]any]

// SetLookups names the services rules may ask about, with each field's
// zero value (lookup.Zero). Rules read client.lookups.<id>.<field>, with
// known (looked up) and found (the service knew the address); a service
// not asked yet is there too, all zero, so a rule never fails on it.
func SetLookups(zeros map[string]map[string]any) {
	m := make(map[string]map[string]any, len(zeros))
	for id, z := range zeros {
		v := maps.Clone(z)
		v["known"], v["found"] = false, false
		m[id] = v
	}
	lookupZeros.Store(&m)
}

func lookupVars(have map[string]Looked) map[string]any {
	zp := lookupZeros.Load()
	if zp == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(*zp))
	for id, z := range *zp {
		l, ok := have[id]
		if !ok {
			out[id] = z
			continue
		}
		m := maps.Clone(z)
		for k, v := range l.Values {
			if _, defined := z[k]; defined && k != "known" && k != "found" {
				m[k] = v
			}
		}
		m["known"], m["found"] = true, l.Found
		out[id] = m
	}
	return out
}
