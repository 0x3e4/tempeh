package api

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// PUT /v1/rooms/paths/{name} writes a room into waiting_room.rooms, or
// changes the one of that name where it stands; DELETE takes it out,
// unless an event names it. PUT /v1/rooms/except writes the paths that
// never wait. All checked as the config would take them.
func TestRoomPaths(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	if code := e.call("PUT", "/v1/rooms/paths/checkout", "reader", []byte(`{"host":"shop.example.com","paths":["/checkout/**"]}`), nil); code != 403 {
		t.Errorf("a reader set one: %d", code)
	}
	for name, bad := range map[string]string{
		"checkout":  `{"host":"a b","paths":["/checkout"]}`,
		"Checkout":  `{"host":"shop.example.com","paths":["/checkout"]}`,
		"checkout2": `{"host":"shop.example.com","paths":[]}`,
		"checkout3": `{"host":"shop.example.com","paths":["checkout"]}`,
		"checkout4": `{"host":"shop.example.com","paths":["/**/x"]}`,
		"checkout5": `{"host":"*.example.com","paths":["/x"],"always":true}`,
		"checkout6": `{"host":"shop.example.com","paths":["/x"],"queue":"lifo"}`,
		"checkout7": `{"host":"shop.example.com","paths":["/x"],"new_per_minute":-2}`,
		"checkout8": `{"host":"shop.example.com","paths":"/x"}`,
	} {
		if code := e.call("PUT", "/v1/rooms/paths/"+name, "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s %s: %d", name, bad, code)
		}
	}
	var rep RoomsReport
	if code := e.call("PUT", "/v1/rooms/paths/checkout", "admin",
		[]byte(`{"host":"Shop.Example.com","paths":[" /checkout/** ","/cart",""],"always":true,"active":200,"new_per_minute":-1,"json":true}`), &rep); code != 200 {
		t.Fatalf("set: %d", code)
	}
	fileHas(t, path, "  rooms:\n    - ")
	fileHas(t, path, "name: checkout\n")
	fileHas(t, path, "always: true\n")
	if len(rep.Paths) != 1 || rep.Paths[0].Host != "shop.example.com" || fmt.Sprint(rep.Paths[0].Paths) != "[/checkout/** /cart]" ||
		!rep.Paths[0].Always || rep.Paths[0].JSON == nil || !*rep.Paths[0].JSON {
		t.Fatalf("listed %+v", rep.Paths)
	}
	if key, always, _ := e.a.Config().RoomKey("shop.example.com", "/cart", false); key != "shop.example.com/checkout" || !always {
		t.Errorf("the room runs: %s %v", key, always)
	}
	if code := e.call("PUT", "/v1/rooms/paths/account", "admin", []byte(`{"host":"shop.example.com","paths":["/account/**","/checkout/**"]}`), &rep); code != 200 {
		t.Fatalf("a second: %d", code)
	}
	// Changed where it stands: still the first, so still the one /checkout is in.
	rep = RoomsReport{}
	if code := e.call("PUT", "/v1/rooms/paths/checkout", "admin", []byte(`{"host":"shop.example.com","paths":["/checkout/**"]}`), &rep); code != 200 {
		t.Fatalf("change: %d", code)
	}
	if len(rep.Paths) != 2 || rep.Paths[0].Name != "checkout" || rep.Paths[0].Always || len(rep.Paths[0].Paths) != 1 {
		t.Errorf("changed %+v", rep.Paths)
	}
	if key, _, _ := e.a.Config().RoomKey("shop.example.com", "/checkout/pay", false); key != "shop.example.com/checkout" {
		t.Errorf("order kept: %s", key)
	}
	// A third, to see the list emptied at the end.
	if code := e.call("PUT", "/v1/rooms/paths/x", "admin", []byte(`{"host":"shop.example.com","paths":["/x"]}`), nil); code != 200 {
		t.Fatalf("x: %d", code)
	}
	// An event names it: no other host for it, and not taken out.
	start := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Hour)
	ev := fmt.Appendf(nil, `{"host":"shop.example.com","room":"checkout","start":%q,"end":%q}`, start.Format(time.RFC3339), start.Add(time.Hour).Format(time.RFC3339))
	if code := e.call("PUT", "/v1/rooms/events/sale", "admin", ev, nil); code != 200 {
		t.Fatalf("event: %d", code)
	}
	if code := e.call("PUT", "/v1/rooms/paths/checkout", "admin", []byte(`{"host":"blog.example.com","paths":["/checkout/**"]}`), nil); code != 409 {
		t.Errorf("another host under an event: %d", code)
	}
	if code := e.call("DELETE", "/v1/rooms/paths/checkout", "admin", nil, nil); code != 409 {
		t.Errorf("taken out under an event: %d", code)
	}
	rep = RoomsReport{}
	if code := e.call("GET", "/v1/rooms", "reader", nil, &rep); code != 200 || len(rep.Paths) != 3 || fmt.Sprint(rep.Paths[0].Events) != "[sale]" {
		t.Errorf("events of a room: %d %+v", code, rep.Paths)
	}
	if code := e.call("DELETE", "/v1/rooms/events/sale", "admin", nil, nil); code != 200 {
		t.Fatalf("event out: %d", code)
	}
	if code := e.call("DELETE", "/v1/rooms/paths/none", "admin", nil, nil); code != 404 {
		t.Errorf("none of that name: %d", code)
	}
	for _, name := range []string{"checkout", "account", "x"} {
		if code := e.call("DELETE", "/v1/rooms/paths/"+name, "admin", nil, &rep); code != 200 {
			t.Fatalf("delete %s: %d", name, code)
		}
	}
	if len(rep.Paths) != 0 || len(e.a.Config().WaitingRoom.Rooms) != 0 {
		t.Errorf("left %+v", rep.Paths)
	}
	// except: the whole list, checked, written as given (case and all).
	for _, bad := range []string{`{"paths":["assets"]}`, `{"paths":["/a//b"]}`, `{"paths":["/a?b"]}`, `{"paths":"/a"}`} {
		if code := e.call("PUT", "/v1/rooms/except", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("except %s: %d", bad, code)
		}
	}
	if code := e.call("PUT", "/v1/rooms/except", "reader", []byte(`{"paths":["/assets/**"]}`), nil); code != 403 {
		t.Errorf("a reader: %d", code)
	}
	if code := e.call("PUT", "/v1/rooms/except", "admin", []byte(`{"paths":["/assets/**"," /API/Health ","/assets/**",""]}`), &rep); code != 200 {
		t.Fatalf("except: %d", code)
	}
	if fmt.Sprint(rep.Except) != "[/assets/** /API/Health]" || !slices.Equal(e.a.Config().WaitingRoom.Except, rep.Except) {
		t.Errorf("except %v", rep.Except)
	}
	if _, _, except := e.a.Config().RoomKey("shop.example.com", "/API/Health", false); !except {
		t.Error("except runs")
	}
	if code := e.call("PUT", "/v1/rooms/except", "admin", []byte(`{"paths":[]}`), &rep); code != 200 || len(rep.Except) != 0 {
		t.Errorf("except emptied: %d %v", code, rep.Except)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "/assets/**") {
		t.Errorf("file still has the old except:\n%s", b)
	}
}

// A room another worker set comes as JSON: its numbers are written whole
// (1000000, not 1e+06).
func TestRoomPathShared(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	r := RoomPath{Name: "checkout", Host: "shop.example.com", Paths: []string{"/checkout/**"}, Active: 1000000}
	raw, _ := json.Marshal([]ConfigOp{{Append: roomPathsAt, Item: r.doc(), Named: r.Name}})
	var ops []ConfigOp
	if err := json.Unmarshal(raw, &ops); err != nil {
		t.Fatal(err)
	}
	if err := e.a.ApplyShared("tempeh-b", ops); err != nil {
		t.Fatal(err)
	}
	fileHas(t, path, "active: 1000000\n")
	if rs := e.a.Config().WaitingRoom.Rooms; len(rs) != 1 || rs[0].Active != 1000000 {
		t.Errorf("rooms %+v", rs)
	}
}
