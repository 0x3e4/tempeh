package engine

import "testing"

// Rules see every service with a lookup, asked or not: zeros and
// known: false before, the answer's fields after; nothing the definition
// does not name.
func TestLookupVars(t *testing.T) {
	SetLookups([]LookupDef{{ID: "abuseipdb", Fields: []LookupField{{Name: "score", Type: "int"}, {Name: "tor", Type: "bool"}}}})
	t.Cleanup(func() { SetLookups(nil) })
	v := lookupVars(nil)
	a := v["abuseipdb"].(map[string]any)
	if a["known"] != false || a["found"] != false || a["score"] != int64(0) {
		t.Fatalf("before: %v", a)
	}
	v = lookupVars(map[string]Looked{"abuseipdb": {Found: true, Values: map[string]any{"score": int64(87), "evil": "x"}}})
	a = v["abuseipdb"].(map[string]any)
	if a["known"] != true || a["found"] != true || a["score"] != int64(87) || a["tor"] != false || a["evil"] != nil {
		t.Fatalf("after: %v", a)
	}
	// The zeros stay as they were for the next request.
	if z := lookupVars(nil)["abuseipdb"].(map[string]any); z["score"] != int64(0) || z["known"] != false {
		t.Fatalf("zeros changed: %v", z)
	}
}
