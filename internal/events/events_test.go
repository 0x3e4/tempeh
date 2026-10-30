package events

import (
	"encoding/json"
	"os"
	"path/filepath"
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
			"signature": "sig1=:SECRET7:", "origin": "https://shop.example.com", "user-agent": "Mozilla/5.0 (x?y)"}}})
	ev, _ := l.Get("1")
	data, _ := json.Marshal(ev)
	for _, secret := range []string{"SECRET1", "SECRET2", "SECRET3", "SECRET4", "SECRET5", "SECRET6", "SECRET7"} {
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
