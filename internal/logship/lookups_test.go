package logship

import (
	"bytes"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func testLookups(t *testing.T) {
	t.Helper()
	prev := engine.LookupDefs()
	engine.SetLookups([]engine.LookupDef{
		{ID: "abuseipdb", Title: "AbuseIPDB", Key: "lookup_abuseipdb", Fields: []engine.LookupField{
			{Name: "score", Key: "lookup_abuseipdb_score", Type: "int"},
			{Name: "tor", Key: "lookup_abuseipdb_tor", Type: "bool"},
			{Name: "usage", Key: "lookup_abuseipdb_usage", Type: "string"},
			{Name: "risk", Key: "lookup_abuseipdb_risk", Type: "float"},
		}},
		{ID: "internetdb", Title: "Shodan InternetDB", Key: "lookup_internetdb", Fields: []engine.LookupField{
			{Name: "tags", Key: "lookup_internetdb_tags", Type: "list"},
			{Name: "ports", Key: "lookup_internetdb_ports", Type: "list", Items: "int"},
		}},
	})
	t.Cleanup(func() { engine.SetLookups(prev) })
}

// A lookup's answer ships as lookup_<id> and lookup_<id>_<field>: only for
// a service that asked, its fields only when it found the address, 0 and
// false kept, empty strings and lists left out, floats as floats; the
// answer itself is not changed.
func TestLookupFields(t *testing.T) {
	testLookups(t)
	if r := eventRecord(blockedEvent("/"), false, false); hasPrefix(r, "lookup_") {
		t.Fatalf("lookup fields without a lookup: %+v", r.Fields)
	}
	ev := blockedEvent("/")
	vals := map[string]any{"score": int64(0), "tor": false, "usage": "", "risk": float64(3)}
	ev.Request.Client.Lookups = map[string]engine.Looked{
		"abuseipdb":  {Found: true, Values: vals},
		"internetdb": {Found: false, Values: map[string]any{"tags": []string{}, "ports": []int64{}}},
		"gone":       {Found: true, Values: map[string]any{"x": true}},
	}
	before := maps.Clone(vals)
	r := eventRecord(ev, false, false)
	if fieldValue(r, "lookup_abuseipdb") != "found" || fieldValue(r, "lookup_abuseipdb_score") != int64(0) ||
		fieldValue(r, "lookup_abuseipdb_tor") != false || hasField(r, "lookup_abuseipdb_usage") ||
		fieldValue(r, "lookup_internetdb") != "not_found" || hasField(r, "lookup_internetdb_tags") || hasPrefix(r, "lookup_gone") {
		t.Fatalf("fields %+v", r.Fields)
	}
	if !maps.Equal(before, vals) {
		t.Fatal("the answer was changed")
	}
	line := string(r.appendJSON(nil))
	if !strings.Contains(line, `"lookup_abuseipdb_risk":3.0`) {
		t.Errorf("a whole float: %s", line)
	}

	ev.Request.Client.Lookups["internetdb"] = engine.Looked{Found: true, Values: map[string]any{"tags": []string{"proxy", "vpn"}, "ports": []int64{22, 80}}}
	r = eventRecord(ev, false, false)
	g := string(newGELFEncoder(&Output{Hostname: "h"}).encode(r))
	for _, want := range []string{`"_lookup_internetdb_ports":"22,80"`, `"_lookup_internetdb_tags":"proxy,vpn"`, `"_lookup_abuseipdb_risk":3.0`} {
		if !strings.Contains(g, want) {
			t.Errorf("GELF lacks %s: %s", want, g)
		}
	}
	// Through the spool and back: the same bytes, the list of ports and
	// the float in their types.
	line2 := r.appendJSON(nil)
	out, err := decodeRecord(append(line2, '\n'))
	if err != nil {
		t.Fatal(err)
	}
	if got := out.appendJSON(nil); !bytes.Equal(got, line2) {
		t.Fatalf("\n%s\n%s", line2, got)
	}
	if v, ok := fieldValue(out, "lookup_internetdb_ports").([]int64); !ok || len(v) != 2 {
		t.Errorf("ports: %T", fieldValue(out, "lookup_internetdb_ports"))
	}
	if v, ok := fieldValue(out, "lookup_abuseipdb_risk").(json.Number); !ok || v != "3.0" {
		t.Errorf("risk: %#v", fieldValue(out, "lookup_abuseipdb_risk"))
	}
	if g2 := string(newGELFEncoder(&Output{Hostname: "h"}).encode(out)); g2 != g {
		t.Errorf("GELF after the spool differs:\n%s\n%s", g, g2)
	}
}

// What a third party wrote ships as data: valid JSON, no control
// characters, whatever the answer held.
func TestLookupFieldsInjection(t *testing.T) {
	testLookups(t)
	ev := blockedEvent("/")
	usage := "a\"b" + string(rune(0x5c)) + "c" + string(rune(0x2028)) + "d" + string(rune(0x0a)) + "}"
	ev.Request.Client.Lookups = map[string]engine.Looked{"abuseipdb": {Found: true, Values: map[string]any{
		"usage": usage, "score": int64(1)}}}
	r := eventRecord(ev, false, false)
	for _, b := range [][]byte{r.appendJSON(nil), newGELFEncoder(&Output{Hostname: "h"}).encode(r)} {
		if !json.Valid(b) || bytes.ContainsAny(b, "\n\r") {
			t.Errorf("not one valid JSON line: %s", b)
		}
	}
}

func hasPrefix(r *Record, p string) bool {
	for _, f := range r.Fields {
		if strings.HasPrefix(f.Key, p) {
			return true
		}
	}
	return false
}

// A float ships as encoding/json writes one, and not at all beyond what a
// 32-bit float holds (an index that mapped it so would refuse the record).
func TestLookupFloats(t *testing.T) {
	f := engine.LookupField{Type: "float"}
	for x, want := range map[float64]string{3: "3.0", 0.25: "0.25", 1e-7: "1e-07", 1e21: "1e+21", -2: "-2.0"} {
		if v, ok := lookupValue(f, x); !ok || v != json.Number(want) {
			t.Errorf("%v: %v %v", x, v, ok)
		}
	}
	if _, ok := lookupValue(f, 1e300); ok {
		t.Error("1e300 shipped")
	}
}
