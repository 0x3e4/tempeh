package api

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/stats"
)

func event(id, ip, path string, asn uint32, action engine.Action, status int) events.Event {
	e := events.Event{ResponseBytes: 100}
	e.Request.ID, e.Request.ClientIP, e.Request.Path, e.Request.Status = id, ip, path, status
	e.Request.Host, e.Request.Method = "shop.example.com", "GET"
	e.Request.Time = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	e.Request.Headers = map[string]string{"user-agent": "sqlmap/1.8"}
	e.Request.Client.ASN, e.Request.Client.Country = asn, "DE"
	if asn == 24940 {
		e.Request.Client.ASOrg = "Hetzner Online GmbH"
	}
	e.Decision.Action, e.Decision.ShadowAction = action, action
	return e
}

func summarize(evs []events.Event) EventSummary {
	t := newTally()
	for i := range evs {
		t.add(&evs[i])
	}
	return t.summary()
}

func keys(rows []stats.KV) (out []string) {
	for _, r := range rows {
		out = append(out, r.Key)
	}
	return out
}

func TestSummarize(t *testing.T) {
	evs := []events.Event{
		event("1", "203.0.113.7", "/wp-login.php", 24940, "block", 403),
		event("2", "203.0.113.7", "/wp-login.php", 24940, "block", 403),
		event("3", "203.0.113.7", "/", 24940, "allow", 200),
	}
	evs[0].Request.Time = evs[2].Request.Time.Add(time.Minute)
	evs[0].Decision.Matches = []engine.Match{{Rule: "scanner"}}
	s := summarize(evs)
	if s.Events != 3 || s.ResponseBytes != 300 || !s.From.Before(s.To) {
		t.Fatalf("%+v", s)
	}
	// Late, from another worker.
	evs[1].Request.Time = evs[2].Request.Time.Add(-time.Hour)
	if got := summarize(evs).From; !got.Equal(evs[1].Request.Time) {
		t.Fatalf("from: %v", got)
	}
	if got := s.Top[stats.Paths]; got[0] != (stats.KV{Key: "/wp-login.php", Count: 2}) || len(got) != 2 {
		t.Fatalf("paths: %+v", got)
	}
	if got := s.Top[stats.BlockedPaths]; len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("blocked paths: %+v", got)
	}
	if got := s.Top[stats.Networks]; len(got) != 1 || got[0] != (stats.KV{Key: "AS24940 Hetzner Online GmbH", Count: 3}) {
		t.Fatalf("networks: %+v", got)
	}
	if got := keys(s.Top[stats.Rules]); len(got) != 1 || got[0] != "scanner" {
		t.Fatalf("rules: %+v", got)
	}
	if got := keys(s.Top[summaryAgents]); len(got) != 1 || got[0] != "sqlmap/1.8" {
		t.Fatalf("agents: %+v", got)
	}
	if got := keys(s.Statuses); got[0] != "403" {
		t.Fatalf("statuses: %+v", got)
	}
	if s.Actions[0] != (stats.KV{Key: "block", Count: 2}) {
		t.Fatalf("actions: %+v", s.Actions)
	}
	if s.Distinct[stats.Paths] != 2 || s.Distinct[stats.Clients] != 1 {
		t.Fatalf("distinct: %+v", s.Distinct)
	}
}

// The lists are cut, what stands behind them is not.
func TestSummarizeLong(t *testing.T) {
	var evs []events.Event
	for i := range summaryRows + 5 {
		evs = append(evs, event("x", "203.0.113.7", "/p/"+string(rune('a'+i)), 0, "allow", 200))
	}
	s := summarize(evs)
	if len(s.Top[stats.Paths]) != summaryRows || s.Distinct[stats.Paths] != summaryRows+5 {
		t.Fatalf("%d of %d", len(s.Top[stats.Paths]), s.Distinct[stats.Paths])
	}
	if _, ok := s.Top[stats.Networks]; ok {
		t.Fatal("a client without a network was counted under no name")
	}
}

func TestSummarizeNothing(t *testing.T) {
	s := summarize(nil)
	if s.Events != 0 || s.Actions == nil || s.Statuses == nil {
		t.Fatalf("%+v", s)
	}
}

func TestEventFilter(t *testing.T) {
	hetzner := event("1", "203.0.113.7", "/Login/", 24940, "block", 403)
	other := event("2", "198.51.100.9", "/", 13335, "allow", 200)
	long := event("3", "198.51.100.9", "/"+longPath(), 13335, "allow", 200)
	other.Request.TLS.JA4 = "t13d1312h2_a44d0ee8b3cc_e381dae6da6b"
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"asn=24940", []string{"1"}},
		{"asn=AS24940", []string{"1"}},
		{"asn=as13335", []string{"2", "3"}},
		{"asn=1", nil},
		{"path=" + url.QueryEscape(stats.PathKey("/Login/")), []string{"1"}},
		{"path=" + url.QueryEscape(stats.PathKey(long.Request.Path)), []string{"3"}},
		{"ip=198.51.100.9&path=%2F", []string{"2"}},
		{"q=hetzner", []string{"1"}},
		{"q=as24940", []string{"1"}},
		{"q=T13D1312H2_a44d0ee8b3cc", []string{"2"}}, // a JA4, or part of one
	} {
		q, _ := url.ParseQuery(tc.query)
		filter, err := eventFilter(q)
		if err != nil {
			t.Fatalf("%s: %v", tc.query, err)
		}
		var got []string
		for _, e := range []events.Event{hetzner, other, long} {
			if filter(&e) {
				got = append(got, e.Request.ID)
			}
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.query, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got %v, want %v", tc.query, got, tc.want)
			}
		}
	}
	// A trace's request id finds its decision.
	byID := event("0fc87c86aba6cf38", "192.0.2.1", "/", 0, "allow", 200)
	if filter, _ := eventFilter(url.Values{"q": {"0FC87C86ABA6CF38"}}); !filter(&byID) || filter(&hetzner) {
		t.Fatal("a request id is not found")
	}
	for _, bad := range []string{"asn=hetzner", "asn=0", "asn=AS", "asn=99999999999"} {
		q, _ := url.ParseQuery(bad)
		if _, err := eventFilter(q); err == nil {
			t.Fatalf("%s was accepted", bad)
		}
	}
}

func longPath() string {
	b := make([]byte, 300)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}

// Through the API: the same filters, the same exposure as the list.
func TestEventSummaryEndpoint(t *testing.T) {
	e := setup(t)
	e.browse("/one")
	e.browse("/one")
	e.browse("/two")
	if !waitFor(func() bool {
		var s EventSummary
		return e.call("GET", "/v1/events/summary", "reader", nil, &s) == http.StatusOK && s.Events == 3
	}) {
		t.Fatal("the decisions never showed up")
	}
	var s EventSummary
	e.call("GET", "/v1/events/summary?path=%2Fone", "reader", nil, &s)
	if s.Events != 2 || len(s.Top[stats.Paths]) != 1 || s.Top[stats.Paths][0].Key != "/one" {
		t.Fatalf("%+v", s)
	}
	if got := e.call("GET", "/v1/events/summary?asn=nonsense", "reader", nil, nil); got != http.StatusBadRequest {
		t.Fatalf("a bad asn: %d", got)
	}
	if got := e.call("GET", "/v1/events?asn=nonsense", "reader", nil, nil); got != http.StatusBadRequest {
		t.Fatalf("a bad asn in the list: %d", got)
	}
	if got := e.call("GET", "/v1/events/summary", "", nil, nil); got != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", got)
	}
	// An event id is still an event id.
	if got := e.call("GET", "/v1/events/nonsense", "reader", nil, nil); got != http.StatusNotFound {
		t.Fatalf("an unknown event: %d", got)
	}
}

func TestStatusVersion(t *testing.T) {
	e := setup(t)
	var st Status
	if e.call("GET", "/v1/status", "reader", nil, &st); st.Version != "1.2.3" {
		t.Fatalf("version %q", st.Version)
	}
	// And where requests go: the main upstream's address, in use.
	if len(st.Upstreams) != 1 || st.Upstreams[0].Host != "" || !st.Upstreams[0].Up || st.Upstreams[0].Weight != 1 || st.Upstreams[0].Checked {
		t.Fatalf("upstreams %+v", st.Upstreams)
	}
}

// fakeCluster stands in for the link to Redis.
type fakeCluster struct {
	up     bool
	synced time.Time
}

func (f fakeCluster) Up() bool             { return f.up }
func (f fakeCluster) Every() time.Duration { return 2 * time.Second }
func (f fakeCluster) Synced() time.Time    { return f.synced }

// The status names how the workers share their state and what this one
// runs; a worker on its own says nothing of a cluster.
func TestStatusCluster(t *testing.T) {
	var st Status
	alone := setup(t)
	if alone.call("GET", "/v1/status", "reader", nil, &st); st.Cluster != nil || st.Nodes != nil {
		t.Fatalf("a worker on its own: cluster %+v, nodes %+v", st.Cluster, st.Nodes)
	}

	e := setupWith(t, "cluster: {node: a, sync: 5s}\n")
	st = Status{}
	e.call("GET", "/v1/status", "reader", nil, &st)
	if st.Cluster == nil || st.Cluster.Via != "files" || !st.Cluster.Up || st.Cluster.Every != "5s" || !st.Cluster.Synced.IsZero() {
		t.Fatalf("workers on a data directory: %+v", st.Cluster)
	}
	if len(st.Nodes) == 0 || !st.Nodes[0].Self || st.Nodes[0].Version != "1.2.3" || st.Nodes[0].Started.IsZero() {
		t.Fatalf("this worker: %+v", st.Nodes)
	}

	synced := time.Now().Add(-time.Second).UTC().Round(time.Millisecond)
	e.a.Cluster = fakeCluster{up: false, synced: synced}
	st = Status{}
	e.call("GET", "/v1/status", "reader", nil, &st)
	if st.Cluster == nil || st.Cluster.Via != "redis" || st.Cluster.Up || st.Cluster.Every != "2s" || !st.Cluster.Synced.Equal(synced) {
		t.Fatalf("through Redis, which stopped answering: %+v", st.Cluster)
	}
}

func waitFor(ok func() bool) bool {
	for range 1000 {
		if ok() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}
