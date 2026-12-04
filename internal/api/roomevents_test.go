package api

import (
	"fmt"
	"testing"
	"time"
)

// PUT /v1/rooms/events/{name} writes an event into waiting_room.events,
// or changes the one of that name; DELETE takes it out. Checked first:
// the event, the end not past, and no two of a host at once.
func TestRoomEvents(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	start := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Hour)
	at := func(d time.Duration) string { return start.Add(d).Format(time.RFC3339) }
	body := func(host string, from, to time.Duration, more string) []byte {
		return fmt.Appendf(nil, `{"host":%q,"start":%q,"end":%q%s}`, host, at(from), at(to), more)
	}
	if code := e.call("PUT", "/v1/rooms/events/sale", "reader", body("shop.example.com", 0, time.Hour, ""), nil); code != 403 {
		t.Errorf("a reader set one: %d", code)
	}
	for name, bad := range map[string][]byte{
		"sale":  body("a b", 0, time.Hour, ""),
		"Sale":  body("shop.example.com", 0, time.Hour, ""),
		"sale2": body("shop.example.com", time.Hour, 0, ""),
		"sale3": body("shop.example.com", 0, time.Hour, `,"prequeue":"soon"`),
		"sale4": body("shop.example.com", 0, time.Hour, `,"queue":"lifo"`),
		"sale5": body("shop.example.com", -72*time.Hour, -71*time.Hour, ""),
		"sale6": []byte(`{"host":"shop.example.com","start":"tomorrow","end":"later"}`),
	} {
		if code := e.call("PUT", "/v1/rooms/events/"+name, "admin", bad, nil); code != 400 {
			t.Errorf("%s %s: %d", name, bad, code)
		}
	}
	var rep RoomsReport
	if code := e.call("PUT", "/v1/rooms/events/sale", "admin", body("Shop.Example.com", 0, 2*time.Hour, `,"prequeue":"30m","shuffle":true,"active":500,"new_per_minute":-1`), &rep); code != 200 {
		t.Fatalf("set: %d", code)
	}
	fileHas(t, path, "  events:\n    - ")
	fileHas(t, path, "name: sale\n")
	fileHas(t, path, "shuffle: true\n")
	if len(rep.Events) != 1 || rep.Events[0].Host != "shop.example.com" || rep.Events[0].Prequeue != "30m" || rep.Events[0].State != EventToCome ||
		rep.Events[0].Opens != at(-30*time.Minute) {
		t.Fatalf("listed %+v", rep.Events)
	}
	if o := e.a.Config().RoomFor("shop.example.com"); len(o.Events) != 1 || !o.Events[0].Shuffle || o.Events[0].Active != 500 {
		t.Errorf("the room has %+v", o.Events)
	}
	// Another of the host at the same time: refused; after it: fine.
	if code := e.call("PUT", "/v1/rooms/events/launch", "admin", body("shop.example.com", time.Hour, 3*time.Hour, ""), nil); code != 409 {
		t.Errorf("two at once: %d", code)
	}
	if code := e.call("PUT", "/v1/rooms/events/launch", "admin", body("shop.example.com", 3*time.Hour, 4*time.Hour, ""), &rep); code != 200 || len(rep.Events) != 2 {
		t.Fatalf("after it: %d %+v", code, rep.Events)
	}
	// Changed under its name: one still, the new times.
	rep = RoomsReport{}
	if code := e.call("PUT", "/v1/rooms/events/sale", "admin", body("shop.example.com", time.Hour, 2*time.Hour, ""), &rep); code != 200 {
		t.Fatalf("change: %d", code)
	}
	if len(rep.Events) != 2 || rep.Events[0].Name != "sale" || rep.Events[0].Start != at(time.Hour) || rep.Events[0].Shuffle {
		t.Errorf("changed %+v", rep.Events)
	}
	if code := e.call("DELETE", "/v1/rooms/events/none", "admin", nil, nil); code != 404 {
		t.Errorf("none of that name: %d", code)
	}
	for _, name := range []string{"sale", "launch"} {
		if code := e.call("DELETE", "/v1/rooms/events/"+name, "admin", nil, &rep); code != 200 {
			t.Fatalf("delete %s: %d", name, code)
		}
	}
	if len(rep.Events) != 0 || len(e.a.Config().WaitingRoom.Events) != 0 {
		t.Errorf("left %+v", rep.Events)
	}
}
