package stats

import (
	"testing"
	"time"
)

// The page views of people and their visits are counted apart from the
// others', in the window and each step, per host, kept with the minute
// and in the days; the pages and where the visits came from are tables.
func TestViewsInReports(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	a.now = func() time.Time { return base.Add(90 * time.Second) }
	if err := a.OpenHistory(t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	a.TrackHosts([]string{"app.example"}, 4)
	view := func(at time.Duration, category, path, from string, visit bool) {
		a.Add(Observation{Time: base.Add(at), Host: "app.example", Action: "allow", Status: 200, Category: category,
			Path: path, PageView: true, Visit: visit, Referrer: from})
	}
	view(0, "browser", "/", "", true)                          // typed in
	view(0, "browser", "/about", "", false)                    // a link on the site
	view(time.Minute, "ai_agent", "/", "search.example", true) // from a search
	view(time.Minute, "search_engine", "/", "", true)          // a bot: no visit
	a.Add(Observation{Time: base, Host: "app.example", Action: "allow", Status: 200, Category: "browser", Path: "/app.css"})

	check := func(name string, rep Report, steps bool) {
		t.Helper()
		if rep.Totals["page_views"] != 3 || rep.Totals["visits"] != 2 || rep.Totals["bot_page_views"] != 1 {
			t.Errorf("%s totals %v", name, rep.Totals)
		}
		if steps {
			var pv, v uint64
			for _, p := range rep.Series {
				pv, v = pv+p.PageViews, v+p.Visits
			}
			if pv != 3 || v != 2 {
				t.Errorf("%s steps: %d views, %d visits", name, pv, v)
			}
		}
	}
	rep := a.Query(time.Hour, time.Minute, 10)
	check("window", rep, true)
	if p := rep.Top[Pages]; len(p) != 2 || p[0].Key != "/" || p[0].Count != 2 {
		t.Errorf("pages %+v", p)
	}
	refs := map[string]uint64{}
	for _, kv := range rep.Top[Referrers] {
		refs[kv.Key] = kv.Count
	}
	if len(refs) != 2 || refs[Direct] != 1 || refs["search.example"] != 1 {
		t.Errorf("referrers %v", refs)
	}
	if hr, ok := a.QueryHost("app.example", time.Hour, time.Minute, 10); ok {
		check("host", hr, true)
	} else {
		t.Error("no host report")
	}
	all, _ := a.QueryAll("", 10)
	check("days", all, false)
	if all.Top[Referrers] == nil {
		t.Error("no referrers in the days")
	}

	// Kept and put back, as another worker or a restart reads it.
	b := New(time.Hour, 8)
	b.now = a.now
	for _, m := range []int64{base.Unix() / 60, base.Unix()/60 + 1} {
		data, ok := a.Minute(m)
		if !ok {
			t.Fatal("minute not kept")
		}
		if err := b.RestoreMinute(data); err != nil {
			t.Fatal(err)
		}
	}
	check("restored", b.Query(time.Hour, time.Minute, 10), true)
}

func TestViewsAdd(t *testing.T) {
	var v Views
	v.add(&Observation{Category: "browser"}) // no page view
	v.add(&Observation{Category: "browser", PageView: true, Visit: true})
	v.add(&Observation{Category: "unknown", PageView: true, Visit: true})
	v.add(&Observation{Category: "tool", PageView: true})
	if v != (Views{PageViews: 1, Visits: 1, BotPageViews: 2}) {
		t.Errorf("views %+v", v)
	}
}
