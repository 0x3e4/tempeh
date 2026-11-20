package history

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/search"
)

func testLookups(t *testing.T) {
	t.Helper()
	prev := engine.LookupDefs()
	engine.SetLookups([]engine.LookupDef{
		{ID: "abuseipdb", Key: "lookup_abuseipdb", Fields: []engine.LookupField{
			{Name: "score", Key: "lookup_abuseipdb_score", Type: "int"},
			{Name: "tor", Key: "lookup_abuseipdb_tor", Type: "bool"},
			{Name: "usage", Key: "lookup_abuseipdb_usage", Type: "string", MaxLen: 16},
		}},
		{ID: "internetdb", Key: "lookup_internetdb", Fields: []engine.LookupField{
			{Name: "tags", Key: "lookup_internetdb_tags", Type: "list", MaxItems: 4, MaxLen: 8},
			{Name: "ports", Key: "lookup_internetdb_ports", Type: "list", Items: "int", MaxItems: 4},
		}},
	})
	t.Cleanup(func() { engine.SetLookups(prev) })
}

// An older decision read back from what log shipping sent keeps the
// lookups' answers in their types, however the log system holds them
// (JSON, Graylog's strings, Elasticsearch's numbers), and a search by them
// finds it there too.
func TestLookupsReadBack(t *testing.T) {
	testLookups(t)
	want := map[string]engine.Looked{
		"abuseipdb":  {Found: true, Values: map[string]any{"score": int64(87), "tor": true, "usage": "Data Center"}},
		"internetdb": {Found: true, Values: map[string]any{"tags": []string{"proxy", "vpn"}, "ports": []int64{22, 80}}},
	}
	for _, r := range []row{
		{"request_id": "r1", "lookup_abuseipdb": "found", "lookup_abuseipdb_score": float64(87), "lookup_abuseipdb_tor": true, "lookup_abuseipdb_usage": "Data Center",
			"lookup_internetdb": "found", "lookup_internetdb_tags": []any{"proxy", "vpn"}, "lookup_internetdb_ports": []any{float64(22), float64(80)}},
		{"request_id": "r1", "lookup_abuseipdb": "found", "lookup_abuseipdb_score": "87", "lookup_abuseipdb_tor": "true", "lookup_abuseipdb_usage": "Data Center",
			"lookup_internetdb": "found", "lookup_internetdb_tags": "proxy,vpn", "lookup_internetdb_ports": "22,80"},
		{"request_id": "r1", "lookup_abuseipdb": "found", "lookup_abuseipdb_score": json.Number("87"), "lookup_abuseipdb_tor": true, "lookup_abuseipdb_usage": "Data Center",
			"lookup_internetdb": "found", "lookup_internetdb_tags": []any{"proxy", "vpn"}, "lookup_internetdb_ports": []any{json.Number("22"), json.Number("80")}},
	} {
		ev := r.event("x", "time", nil)
		if !reflect.DeepEqual(ev.Request.Client.Lookups, want) {
			t.Fatalf("from %v:\n%#v", r, ev.Request.Client.Lookups)
		}
		for _, q := range []string{"lookup_abuseipdb_score:>=75", "lookup_abuseipdb_tor:true", "lookup_internetdb_ports:80", "lookup_internetdb_tags:vpn"} {
			if p, err := search.Parse(q); err != nil || !p.Match(&ev) {
				t.Errorf("%s does not find it: %v", q, err)
			}
		}
	}
	nf := row{"request_id": "r2", "lookup_abuseipdb": "not_found", "lookup_abuseipdb_score": float64(99)}.event("x", "time", nil)
	if l := nf.Request.Client.Lookups["abuseipdb"]; l.Found || len(l.Values) != 0 || len(nf.Request.Client.Lookups) != 1 {
		t.Fatalf("not found: %+v", nf.Request.Client.Lookups)
	}
	if none := (row{"request_id": "r3", "lookup_nobody": "found"}).event("x", "time", nil); none.Request.Client.Lookups != nil {
		t.Fatalf("lookups on a decision without them: %+v", none.Request.Client.Lookups)
	}
}

// What a log record says is held to the definitions: a value too long, too
// many, of another type or not a number comes back cut or at zero, and a
// service or field no definition names not at all.
func TestLookupsReadBackBounded(t *testing.T) {
	testLookups(t)
	ev := row{"request_id": "r1", "lookup_abuseipdb": "found", "lookup_abuseipdb_score": "1e300", "lookup_abuseipdb_tor": "yes",
		"lookup_abuseipdb_usage": strings.Repeat("x", 10000), "lookup_internetdb": "found",
		"lookup_internetdb_tags": strings.Repeat("abcdefghijk,", 1000), "lookup_internetdb_ports": "NaN,1,2,3,4,5"}.event("x", "time", nil)
	a, i := ev.Request.Client.Lookups["abuseipdb"].Values, ev.Request.Client.Lookups["internetdb"].Values
	if _, has := a["score"]; has || a["tor"] != nil || len(a["usage"].(string)) != 16 {
		t.Errorf("abuseipdb: %v", a)
	}
	if tags := i["tags"].([]string); len(tags) != 4 || len(tags[0]) != 8 || !reflect.DeepEqual(i["ports"], []int64{1, 2, 3, 4}) {
		t.Errorf("internetdb: %v", i)
	}
	// A whole decision (full_message): only what the definitions name.
	full := `{"request":{"id":"r9","client":{"lookups":{"abuseipdb":{"found":true,"values":{"score":12,"evil":"x"}},"nobody":{"found":true,"values":{}}}}}}`
	ev = row{"full_message": full}.event("x", "time", nil)
	if l := ev.Request.Client.Lookups; len(l) != 1 || l["abuseipdb"].Values["score"] != int64(12) || l["abuseipdb"].Values["evil"] != nil {
		t.Fatalf("full_message: %+v", l)
	}
	if w := wanted(); !slices.Contains(w, "lookup_abuseipdb") || !slices.Contains(w, "lookup_internetdb_ports") || !slices.Contains(w, "greynoise") {
		t.Errorf("fields asked for: %v", w)
	}
}

// A field a record lacks, as one written before a definition gained it, is
// not there when read back: the search does not take it for a zero.
func TestLookupsReadBackMissingField(t *testing.T) {
	testLookups(t)
	ev := row{"request_id": "r1", "lookup_abuseipdb": "found", "lookup_abuseipdb_score": float64(5),
		"lookup_internetdb": "found", "lookup_internetdb_tags": "[bad],vpn"}.event("x", "time", nil)
	if _, has := ev.Request.Client.Lookups["abuseipdb"].Values["tor"]; has {
		t.Fatalf("a field the record lacks: %+v", ev.Request.Client.Lookups)
	}
	if p, _ := search.Parse("lookup_abuseipdb_tor:false"); p.Match(&ev) {
		t.Error("a field the record lacks matched as false")
	}
	if tags := ev.Request.Client.Lookups["internetdb"].Values["tags"]; !reflect.DeepEqual(tags, []string{"[bad]", "vpn"}) {
		t.Errorf("GELF's items, the first starting with [: %v", tags)
	}
}
