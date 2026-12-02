package api

import (
	"net/http"
	"testing"
	"time"
)

// PUT /v1/rooms/settings writes how many visitors a host takes into
// tempeh.yaml: for every host (waiting_room.active, idle) or one of its own
// (waiting_room.hosts); DELETE takes a host's out.
func TestRoomSettings(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	if code := e.call("PUT", "/v1/rooms/settings", "reader", []byte(`{"active":300}`), nil); code != 403 {
		t.Errorf("a reader changed it: %d", code)
	}
	for _, bad := range []string{`{"active":0}`, `{"active":20000000}`, `{"active":5,"idle":"10s"}`,
		`{"host":"a b","active":5}`, `{"host":"shop.example.com","active":5,"idle":"5m"}`} {
		if code := e.call("PUT", "/v1/rooms/settings", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	var rep RoomsReport
	if code := e.call("PUT", "/v1/rooms/settings", "admin", []byte(`{"active":300,"idle":"10m"}`), &rep); code != 200 {
		t.Fatalf("every host's: %d", code)
	}
	fileHas(t, path, "waiting_room:\n  active: 300\n  idle: 10m\n")
	if rep.Active != 300 || rep.Idle != "10m0s" || e.a.Config().RoomFor("any.example.com").Idle != 10*time.Minute {
		t.Errorf("report %+v", rep)
	}
	if code := e.call("PUT", "/v1/rooms/settings", "admin", []byte(`{"host":"Shop.Example.com","active":50}`), &rep); code != 200 {
		t.Fatalf("a host's: %d", code)
	}
	fileHas(t, path, "  hosts:\n    shop.example.com:\n      active: 50\n")
	if len(rep.Hosts) != 1 || rep.Hosts[0].Host != "shop.example.com" || rep.Hosts[0].Active != 50 {
		t.Errorf("hosts %+v", rep.Hosts)
	}
	if o := e.a.Config().RoomFor("shop.example.com"); o.Active != 50 {
		t.Errorf("the room takes %d", o.Active)
	}
	if code := e.call("DELETE", "/v1/rooms/settings/hosts/blog.example.com", "admin", nil, nil); code != 404 {
		t.Errorf("a host without an entry: %d", code)
	}
	if code := e.call("DELETE", "/v1/rooms/settings/hosts/shop.example.com", "admin", nil, &rep); code != 200 || len(rep.Hosts) != 0 {
		t.Fatalf("delete: %d %+v", code, rep.Hosts)
	}
	if o := e.a.Config().RoomFor("shop.example.com"); o.Active != 300 {
		t.Errorf("after delete %d", o.Active)
	}
}

// The dashboard: an admin changes it, from the page only.
func TestRoomSettingsDashboard(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, _ := c.do("PUT", "/api/rooms/settings", `{"active":200}`, func(r *http.Request) { r.Header.Del(actionHeader) }); code != 403 {
		t.Errorf("without the page's header: %d", code)
	}
	if code, b := c.do("PUT", "/api/rooms/settings", `{"host":"*.example.net","active":20}`, nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "    '*.example.net':\n      active: 20\n")
}

// "all" and "*" in any case are every host; a number another worker passes
// on is written as the integer it is.
func TestRoomSettingsEveryHost(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	for _, h := range []string{"All", "*"} {
		if code := e.call("PUT", "/v1/rooms/settings", "admin", []byte(`{"host":"`+h+`","active":1000000}`), nil); code != 200 {
			t.Fatalf("%s: %d", h, code)
		}
	}
	fileHas(t, path, "waiting_room:\n  active: 1000000\n")
	if len(roomHosts(e.a.Config())) != 0 {
		t.Errorf("a host entry for all: %+v", roomHosts(e.a.Config()))
	}
	ch, err := e.a.changes([]ConfigOp{{Set: []string{"waiting_room", "active"}, Value: float64(1000000)}})
	if err != nil || ch[0].Value != int64(1000000) {
		t.Errorf("passed on: %v %#v", err, ch[0].Value)
	}
}
