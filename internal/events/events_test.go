package events

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Regression: secrets in query strings must not be stored, because events
// are readable with the dashboard (read-only) token and end up in log files.
func TestRedaction(t *testing.T) {
	l, err := Open(Options{Ring: 10, Redact: []string{"authorization"}})
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Event{Request: engine.Request{ID: "1", Path: "/reset",
		Query:   "lang=en&token=s3cr3t&Reset_Token=abc&oauth%5Fcode=xyz&%2574oken=hidden&q=union+select&flag",
		Headers: map[string]string{"authorization": "Bearer abc", "cookie": "sid=xyz; theme=dark", "user-agent": "x"}}})
	ev, _ := l.Get("1")
	if want := "lang=en&token=[redacted]&Reset_Token=[redacted]&oauth%5Fcode=[redacted]&%2574oken=[redacted]&q=union+select&flag"; ev.Request.Query != want {
		t.Errorf("query = %q\nwant    %q", ev.Request.Query, want)
	}
	h := ev.Request.Headers
	if h["authorization"] != "[redacted]" || h["cookie"] != "sid=*; theme=*" || h["user-agent"] != "x" {
		t.Errorf("headers = %v", h)
	}
}

// Regression: a secret also hides in a URL inside a parameter (the wait
// challenge's to=, a login's next=), in the Referer the page's own
// requests send, and in headers the list doesn't name.
func TestRedactionInURLs(t *testing.T) {
	l, err := Open(Options{Ring: 10, Redact: []string{"authorization"}})
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Event{Request: engine.Request{ID: "1", Path: "/.tempeh/challenge",
		Query: "wait=abc&to=%2Freset%3Ftoken%3DSECRET1%26lang%3Den&next=%2Fa%3Fnext%3D%252Fb%253Fcode%253DSECRET2&plain=%2Fx",
		Headers: map[string]string{
			"referer":        "https://shop.example.com/reset?token=SECRET3&lang=en#top",
			"x-access-token": "SECRET4", "x-goog-api-key": "SECRET5", "x-csrf-token": "SECRET6",
			"cf-access-jwt-assertion": "SECRET8", "x-amzn-oidc-data": "SECRET9", "x-goog-iap-jwt-assertion": "SECRET10", "x-jwt": "JWTSECRET",
			"x-saml-assertion": "SECRET11", "x_amzn_oidc_data": "SECRET12",
			"signature": "sig1=:SECRET7:", "origin": "https://shop.example.com", "user-agent": "Mozilla/5.0 (x?y)"}}})
	ev, _ := l.Get("1")
	data, _ := json.Marshal(ev)
	for _, secret := range []string{"SECRET1", "SECRET2", "SECRET3", "SECRET4", "SECRET5", "SECRET6", "SECRET7", "SECRET8", "SECRET9", "SECRET10", "SECRET11", "SECRET12", "JWTSECRET"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("%s stored: %s", secret, data)
		}
	}
	r := ev.Request
	if !strings.HasPrefix(r.Query, "wait=abc&to=%2Freset%3Ftoken%3D%5Bredacted%5D%26lang%3Den&") || !strings.HasSuffix(r.Query, "&plain=%2Fx") {
		t.Errorf("query = %q", r.Query)
	}
	if h := r.Headers; h["referer"] != "https://shop.example.com/reset?token=[redacted]&lang=en#top" ||
		h["origin"] != "https://shop.example.com" || h["user-agent"] != "Mozilla/5.0 (x?y)" {
		t.Errorf("headers = %v", h)
	}
}

func TestRedactionCanBeDisabled(t *testing.T) {
	l, _ := Open(Options{Ring: 10, RedactQuery: []string{}})
	l.Record(Event{Request: engine.Request{ID: "1", Query: "token=x", Headers: map[string]string{}}})
	if ev, _ := l.Get("1"); ev.Request.Query != "token=x" {
		t.Errorf("explicit empty list should disable redaction, got %q", ev.Request.Query)
	}
}

// Regression: no client-controlled field is kept at full size.
func TestRecordBoundsFields(t *testing.T) {
	l, _ := Open(Options{Ring: 10})
	big := strings.Repeat("A", 30_000)
	ev := Event{Request: engine.Request{ID: "1", Method: big, Host: big, Path: big, Query: big, Proto: big,
		Headers: map[string]string{"x": big}}}
	ev.Request.TLS.SNI, ev.Request.TLS.ALPN, ev.Request.TLS.JA4 = big, big, big
	ev.Decision.Reason = big
	l.Record(ev)
	got, _ := l.Get("1")
	b, _ := json.Marshal(got)
	if len(b) > 16_000 {
		t.Fatalf("stored event is %d bytes", len(b))
	}
}

// Thousands of empty headers, or an MCP message naming a huge tool, cost
// the ring next to nothing per event either.
func TestRecordBoundsCounts(t *testing.T) {
	l, _ := Open(Options{Ring: 10})
	h := map[string]string{"host": "shop.example.com", "user-agent": "Mozilla/5.0"}
	for i := range 10_000 {
		h["x-"+strings.Repeat("n", 300)+strconv.Itoa(i)] = ""
	}
	big := strings.Repeat("A", 250_000)
	ev := Event{Request: engine.Request{ID: "1", Headers: h, Route: big}}
	ev.Request.MCP.Tools = []string{big}
	ev.Request.MCP.Resources = make([]string, 5_000)
	ev.Request.MCP.Resources[0] = "file:///x?token=hunter2"
	ev.Request.Body.Fields = []string{big}
	l.Record(ev)
	got, _ := l.Get("1")
	r := got.Request
	if len(r.Headers) > maxHeaders+3 || r.Headers[omittedHeader] == "" {
		t.Fatalf("%d headers kept, omitted %q", len(r.Headers), r.Headers[omittedHeader])
	}
	if r.Headers["host"] != "shop.example.com" || r.Headers["user-agent"] != "Mozilla/5.0" {
		t.Fatalf("host or user agent lost: %q %q", r.Headers["host"], r.Headers["user-agent"])
	}
	for k := range r.Headers {
		if len(k) > maxShortBytes+20 {
			t.Fatalf("a header name of %d bytes", len(k))
		}
	}
	if len(r.MCP.Resources) != maxListItems || strings.Contains(r.MCP.Resources[0], "hunter2") {
		t.Fatalf("%d resources, first %q", len(r.MCP.Resources), r.MCP.Resources[0])
	}
	b, _ := json.Marshal(got)
	if len(b) > 40_000 {
		t.Fatalf("stored event is %d bytes", len(b))
	}
	if len(ev.Request.MCP.Tools[0]) != len(big) {
		t.Fatal("the caller's request was changed")
	}
}

// The tap (log shipping) must only ever see redacted events.
func TestTapSeesRedactedEvent(t *testing.T) {
	l, err := Open(Options{Ring: 10, Redact: []string{"authorization"}})
	if err != nil {
		t.Fatal(err)
	}
	var got *Event
	l.Tap = func(ev *Event) { c := *ev; got = &c }
	l.Record(Event{Request: engine.Request{ID: "1", Query: "token=s3cr3t",
		Headers: map[string]string{"authorization": "Bearer abc", "cookie": "sid=xyz"}}})
	if got == nil {
		t.Fatal("tap not called")
	}
	if got.Request.Query != "token=[redacted]" || got.Request.Headers["authorization"] != "[redacted]" ||
		got.Request.Headers["cookie"] != "sid=*" {
		t.Errorf("tap saw unredacted data: %+v", got.Request)
	}
}

func TestRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	now := time.Now().UTC()
	line := func(id string, age time.Duration) string {
		b, _ := json.Marshal(Event{Request: engine.Request{ID: id, Time: now.Add(-age)}})
		return string(b) + "\n"
	}
	// The rotated file holds the older events; a crash cut the last line short.
	os.WriteFile(path+".1", []byte(line("old", 48*time.Hour)+line("a", 3*time.Hour)), 0o640)
	os.WriteFile(path, []byte(line("b", 2*time.Hour)+"not json\n"+line("c", time.Hour)+`{"request":{"id":"cut`), 0o640)

	l, err := Open(Options{Path: path, Ring: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var seen []string
	n, err := l.Restore(now.Add(-24*time.Hour), func(e *Event) { seen = append(seen, e.Request.ID) })
	if err != nil || n != 3 || strings.Join(seen, ",") != "a,b,c" {
		t.Fatalf("restored %d %v: %v", n, seen, err)
	}
	// The ring keeps the newest, newest first; nothing is written back.
	if got := l.Recent(10, nil); len(got) != 2 || got[0].Request.ID != "c" || got[1].Request.ID != "b" {
		t.Errorf("ring %v", got)
	}

	if n, err := (&Log{}).Restore(now, nil); n != 0 || err != nil {
		t.Errorf("no file: %d %v", n, err)
	}
}

// A rule's error can quote the whole request it failed on.
func TestRecordBoundsErrors(t *testing.T) {
	l, _ := Open(Options{Ring: 10})
	ev := Event{Request: engine.Request{ID: "1"}}
	for range 100 {
		ev.Decision.Errors = append(ev.Decision.Errors, "x: "+strings.Repeat("A", 60_000))
	}
	l.Record(ev)
	got, _ := l.Get("1")
	if b, _ := json.Marshal(got); len(got.Decision.Errors) > maxListItems || len(b) > 20_000 {
		t.Fatalf("%d errors, %d bytes", len(got.Decision.Errors), len(b))
	}
}

// Gen moves with every event kept, except those Quiet names (the
// dashboard's own requests through the edge).
func TestGenQuiet(t *testing.T) {
	l, err := Open(Options{Ring: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Quiet = func(e *Event) bool { return e.Request.Host == "dash.example.com" }
	l.Record(Event{Request: engine.Request{ID: "a", Host: "shop.example.com", Headers: map[string]string{}}})
	if l.Gen() != 1 {
		t.Fatalf("gen %d after a decision", l.Gen())
	}
	l.Record(Event{Request: engine.Request{ID: "b", Host: "dash.example.com", Headers: map[string]string{}}})
	if l.Gen() != 1 || len(l.Recent(10, nil)) != 2 {
		t.Errorf("gen %d after the dashboard's own request (kept %d)", l.Gen(), len(l.Recent(10, nil)))
	}
}

// TestReadersHoldNoRecord: what a reader does per event (a search over
// clients' fields of kilobytes, an analysis) runs outside the buffer's
// lock, which every request needs to record its decision. A record made
// while a filter runs must not wait for it.
func TestReadersHoldNoRecord(t *testing.T) {
	l, err := Open(Options{Ring: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := range 50 {
		l.Record(Event{Request: engine.Request{ID: fmt.Sprintf("%016x", i), Method: "GET", Path: "/"}})
	}
	recorded := func() bool {
		done := make(chan struct{})
		go func() {
			l.Record(Event{Request: engine.Request{ID: "ffffffffffffffff", Method: "GET", Path: "/new"}})
			close(done)
		}()
		select {
		case <-done:
			return true
		case <-time.After(2 * time.Second):
			return false
		}
	}
	for name, read := range map[string]func(func(*Event) bool){
		"Page":      func(f func(*Event) bool) { l.Page(10, "", f) },
		"Recent":    func(f func(*Event) bool) { l.Recent(10, f) },
		"Each":      func(f func(*Event) bool) { l.Each(func(e *Event) { f(e) }) },
		"EachUntil": func(f func(*Event) bool) { l.EachUntil(f) },
	} {
		ok, asked := true, false
		read(func(e *Event) bool {
			if !asked {
				asked = true
				ok = recorded()
			}
			return true
		})
		if !asked || !ok {
			t.Errorf("%s: a record waited for the reader (asked %v)", name, asked)
		}
	}
	// The snapshot keeps the events as they were when it was taken.
	snap := l.Snapshot()
	for range 200 {
		l.Record(Event{Request: engine.Request{ID: "0000000000000000", Method: "POST", Path: "/later"}})
	}
	if snap[0].Request.Path != "/new" || snap[0].Request.Method != "GET" {
		t.Errorf("the snapshot changed: %+v", snap[0].Request)
	}
}
