package config

import (
	"strings"
	"testing"
	"time"
)

// waiting_room has defaults, a host's own capacity (the closest entry
// wins), and checked bounds.
func TestWaitingRoom(t *testing.T) {
	c, err := loadYAML(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if o := c.RoomFor("shop.example.com"); o.Active != DefaultRoomActive || o.Idle != DefaultRoomIdle || c.WaitingRoom.Cookie != DefaultRoomCookie {
		t.Errorf("defaults: %+v %q", o, c.WaitingRoom.Cookie)
	}
	c, err = loadYAML(t, "waiting_room:\n  active: 500\n  idle: 2m\n  hosts:\n    \"*.example.com\": {active: 50}\n    Shop.Example.com: {active: 300}\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]int{"shop.example.com": 300, "blog.example.com": 50, "example.org": 500} {
		if o := c.RoomFor(host); o.Active != want || o.Idle != 2*time.Minute {
			t.Errorf("%s: %+v, want %d", host, o, want)
		}
	}
	for _, body := range []string{"waiting_room: {active: -1}", "waiting_room: {idle: 10s}", "waiting_room: {cookie: \"a b\"}",
		"waiting_room: {hosts: {\"a b\": {active: 1}}}", "waiting_room: {hosts: {shop.example.com: {active: 0}}}"} {
		if _, err := loadYAML(t, body+"\n"); err == nil || !strings.Contains(err.Error(), "waiting_room") {
			t.Errorf("%s: %v", body, err)
		}
	}
}
