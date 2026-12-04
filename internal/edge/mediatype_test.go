package edge

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

func TestMediaType(t *testing.T) {
	for ct, want := range map[string]string{
		"":                         "",
		"text/html; charset=utf-8": "text/html",
		" Application/JSON ":       "application/json",
		"text/html\r\nx-evil: 1":   "text/htmlx-evil:1",
		"image/été":                "image/t",
		strings.Repeat("a", 300):   strings.Repeat("a", maxMediaType),
	} {
		if got := mediaType(ct); got != want {
			t.Errorf("mediaType(%q) = %q, want %q", ct, got, want)
		}
	}
}

// The stats get what the client sent and what it got from the event, so a
// decision another worker made counts the same.
func TestObservationAnswer(t *testing.T) {
	ev := events.Event{
		Request:     engine.Request{Proto: "HTTP/2.0", Headers: map[string]string{"user-agent": "curl/8.11.0"}, Status: 200},
		ContentType: "text/html",
		Cache:       "hit",
	}
	o := Observation(&ev)
	if o.UserAgent != "curl/8.11.0" || o.Proto != "HTTP/2.0" || o.ContentType != "text/html" || o.CacheStatus != "hit" {
		t.Errorf("observation %+v", o)
	}
}

// What an event and the stats keep of a long header is a copy of its
// start: the header itself is not kept alive by it.
func TestLongHeadersCopied(t *testing.T) {
	ct := "application/octet-stream" + strings.Repeat("x", 10<<10) + "; name=x"
	got := mediaType(ct)
	if len(got) != maxMediaType || unsafe.StringData(got) == unsafe.StringData(ct) {
		t.Errorf("mediaType kept %d bytes, shared %v", len(got), unsafe.StringData(got) == unsafe.StringData(ct))
	}
	short := "text/html"
	if mediaType(short) != short {
		t.Error("a short type changed")
	}
	ua := "Mozilla/5.0 " + strings.Repeat("y", 64<<10)
	if got := userAgent(ua); len(got) != maxUserAgent || unsafe.StringData(got) == unsafe.StringData(ua) {
		t.Errorf("userAgent kept %d bytes", len(got))
	}
	if userAgent("curl/8") != "curl/8" {
		t.Error("a short User-Agent changed")
	}
}
