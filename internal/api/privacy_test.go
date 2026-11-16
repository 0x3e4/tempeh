package api

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/state"
)

// With pseudonyms the events name clients by pseudonym: a filter by
// address finds them, one by network is refused, and an operator bans or
// forgives a client by the pseudonym the dashboard shows.
func TestPrivacyAPI(t *testing.T) {
	e := setup(t)
	e.a.Edge.Privacy, _ = privacy.New(nil)
	resp, err := http.Get(e.front.URL + "/hello")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	ev := e.a.Edge.Events.Recent(1, nil)[0]
	name := ev.Request.ClientIP
	if !privacy.IsPseudonym(name) {
		t.Fatalf("event client %q", name)
	}

	var evs []events.Event
	if code := e.call("GET", "/v1/events?ip=127.0.0.1", "reader", nil, &evs); code != 200 || len(evs) == 0 || evs[0].Request.ClientIP != name {
		t.Fatalf("by address: %d %d", code, len(evs))
	}
	if code := e.call("GET", "/v1/events?ip="+name+"", "reader", nil, &evs); code != 200 || len(evs) == 0 {
		t.Fatalf("by pseudonym: %d %d", code, len(evs))
	}
	if code := e.call("GET", "/v1/events?ip=127.0.0.0/8", "reader", nil, nil); code != http.StatusBadRequest {
		t.Fatalf("by network: %d", code)
	}
	// The query names the client as ip= does: an address, as a field's
	// value or a word, is its pseudonym; a network or a pattern is none.
	for _, q := range []string{"ip:127.0.0.1", "client_ip:127.0.0.1 AND hello", "127.0.0.1", `ip:"127.0.0.1"`, "ip:" + name} {
		evs = nil
		if code := e.call("GET", "/v1/events?q="+url.QueryEscape(q), "reader", nil, &evs); code != 200 || len(evs) == 0 || evs[0].Request.ClientIP != name {
			t.Errorf("q=%s: %d %d", q, code, len(evs))
		}
	}
	if code := e.call("GET", "/v1/events?q="+url.QueryEscape("NOT ip:127.0.0.1"), "reader", nil, &evs); code != 200 || len(evs) != 0 {
		t.Errorf("NOT ip:127.0.0.1: %d %d", code, len(evs))
	}
	for _, q := range []string{"ip:127.0.0.0/8", "ip:127.*", "hello OR -ip:127.0.0.?"} {
		if code := e.call("GET", "/v1/events?q="+url.QueryEscape(q), "reader", nil, nil); code != http.StatusBadRequest {
			t.Errorf("q=%s: %d", q, code)
		}
	}

	var ban state.Ban
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"`+name+`","ttl":"1h"}`), &ban); code != http.StatusCreated || ban.Value != "127.0.0.1" {
		t.Fatalf("ban by pseudonym: %d %+v", code, ban)
	}
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"ip-aaaaaaaaaaaa"}`), nil); code != http.StatusBadRequest {
		t.Fatalf("a pseudonym never seen: %d", code)
	}
	if code := e.call("POST", "/v1/clients/"+name+"/forgive", "admin", nil, nil); code != http.StatusNoContent {
		t.Fatalf("forgive by pseudonym: %d", code)
	}
	if code := e.call("POST", "/v1/clients/ip-aaaaaaaaaaaa/forgive", "admin", nil, nil); code != http.StatusBadRequest {
		t.Fatalf("forgive a pseudonym never seen: %d", code)
	}
	if strings.Contains(name, "127.0.0.1") {
		t.Fatal("the pseudonym holds the address")
	}
}
