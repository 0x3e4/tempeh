package search

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

func testLookups(t *testing.T) {
	t.Helper()
	prev := engine.LookupDefs()
	engine.SetLookups([]engine.LookupDef{
		{ID: "abuseipdb", Key: "lookup_abuseipdb", Fields: []engine.LookupField{
			{Name: "score", Key: "lookup_abuseipdb_score", Type: "int"},
			{Name: "tor", Key: "lookup_abuseipdb_tor", Type: "bool"},
			{Name: "usage", Key: "lookup_abuseipdb_usage", Type: "string"},
			{Name: "kind", Key: "lookup_abuseipdb_kind", Type: "string", Enum: []string{"Hosting", "ISP"}},
		}},
		{ID: "internetdb", Key: "lookup_internetdb", Fields: []engine.LookupField{
			{Name: "tags", Key: "lookup_internetdb_tags", Type: "list"},
			{Name: "ports", Key: "lookup_internetdb_ports", Type: "list", Items: "int"},
		}},
	})
	t.Cleanup(func() { engine.SetLookups(prev) })
}

func lookedEvent(l map[string]engine.Looked) *events.Event {
	e := &events.Event{}
	e.Request.ID, e.Decision.Action = "r1", engine.ActionBlock
	e.Request.Client.Lookups = l
	return e
}

// A lookup's fields match as log shipping sends them: a client a service
// did not ask, or did not find, has none of them, so :0 and :false match
// only answers; values match in any type they come back in.
func TestLookupSearch(t *testing.T) {
	testLookups(t)
	typed := lookedEvent(map[string]engine.Looked{
		"abuseipdb":  {Found: true, Values: map[string]any{"score": int64(0), "tor": false, "usage": "Data Center", "kind": "Hosting"}},
		"internetdb": {Found: true, Values: map[string]any{"tags": []string{"proxy"}, "ports": []int64{22, 1080}}},
	})
	var fromJSON events.Event // as a whole decision comes back from a log record, or another worker
	b, _ := json.Marshal(typed)
	if err := json.Unmarshal(b, &fromJSON); err != nil {
		t.Fatal(err)
	}
	notFound := lookedEvent(map[string]engine.Looked{"abuseipdb": {Values: map[string]any{"score": int64(0), "tor": false}}})
	unasked := lookedEvent(nil)
	for q, want := range map[string][4]bool{ // typed, from JSON, not found, never asked
		"lookup_abuseipdb_score:0":                  {true, true, false, false},
		"lookup_abuseipdb_score:[0 TO 10]":          {true, true, false, false},
		"lookup_abuseipdb_tor:false":                {true, true, false, false},
		"lookup_abuseipdb:found":                    {true, true, false, false},
		"lookup_abuseipdb:NOT_FOUND":                {false, false, true, false},
		"_exists_:lookup_abuseipdb":                 {true, true, true, false},
		"lookup_abuseipdb_usage:*center*":           {true, true, false, false},
		"lookup_abuseipdb_kind:hosting":             {true, true, false, false},
		"lookup_internetdb_tags:proxy":              {true, true, false, false},
		"lookup_internetdb_ports:1080":              {true, true, false, false},
		"NOT lookup_abuseipdb_score:>50":            {true, true, true, true},
		"LOOKUP_ABUSEIPDB_SCORE:0 AND action:block": {true, true, false, false},
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		for i, e := range []*events.Event{typed, &fromJSON, notFound, unasked} {
			if got := p.Match(e); got != want[i] {
				t.Errorf("%s on event %d: %v", q, i, got)
			}
		}
	}
}

// A log system is asked for bools, numbers, the marker and words of an
// enum (held whole there), never for free text or a list; a name no
// definition has says which there are.
func TestLookupMusts(t *testing.T) {
	testLookups(t)
	for q, want := range map[string]string{
		"lookup_abuseipdb_score:>=75":                                "lookup_abuseipdb_score=75..+Inf",
		"lookup_abuseipdb_tor:TRUE":                                  "lookup_abuseipdb_tor=[true]",
		"lookup_abuseipdb:FOUND":                                     "lookup_abuseipdb=[found]",
		"lookup_abuseipdb_kind:hosting":                              "lookup_abuseipdb_kind=[Hosting]",
		"lookup_abuseipdb_usage:center AND lookup_internetdb_tags:x": "",
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var got []string
		for _, c := range p.Musts() {
			if c.Range {
				got = append(got, c.Field+"="+formatNumber(c.Lo)+".."+formatNumber(c.Hi))
			} else {
				got = append(got, c.Field+"="+fmt.Sprint(c.Values))
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %s, want %s", q, strings.Join(got, " "), want)
		}
	}
	if _, err := Parse("lookup_nobody_x:1"); err == nil || !strings.Contains(err.Error(), "lookup_abuseipdb_*") {
		t.Errorf("an unknown lookup field: %v", err)
	}
	if _, err := Parse("lookup_internetdb_tags:[1 TO 2]"); err == nil {
		t.Error("a range on a list")
	}
	for _, n := range Names() {
		if strings.HasPrefix(n, "lookup_") {
			t.Errorf("a field log shipping always names starts with lookup_: %s", n)
		}
	}
	// A reload with other definitions: their fields, not the old ones.
	engine.SetLookups([]engine.LookupDef{{ID: "other", Key: "lookup_other", Fields: []engine.LookupField{{Name: "x", Key: "lookup_other_x", Type: "bool"}}}})
	if _, err := Parse("lookup_other_x:true"); err != nil {
		t.Errorf("after a reload: %v", err)
	}
	if _, err := Parse("lookup_abuseipdb_score:1"); err == nil {
		t.Error("a field of definitions gone")
	}
}
