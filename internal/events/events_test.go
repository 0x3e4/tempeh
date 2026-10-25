package events

import (
	"encoding/json"
	"strings"
	"testing"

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
