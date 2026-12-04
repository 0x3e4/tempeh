package config

import (
	"maps"
	"slices"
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

// waiting_room.auto is off without a threshold, narrows to its hosts, and
// its bounds are checked.
func TestWaitingRoomAuto(t *testing.T) {
	c, _ := loadYAML(t, "")
	if _, on := c.RoomAuto("shop.example.com"); on {
		t.Error("on without a threshold")
	}
	c, err := loadYAML(t, "waiting_room: {auto: {in_flight: 200, latency: 3s, errors: 50, hosts: [\"*.example.com\"]}}\n")
	if err != nil {
		t.Fatal(err)
	}
	a, on := c.RoomAuto("shop.example.com")
	if !on || a.InFlight != 200 || a.Latency != 3*time.Second || a.Errors != 50 || a.For != DefaultRoomAutoFor {
		t.Errorf("set: %v %+v", on, a)
	}
	if _, on := c.RoomAuto("example.org"); on {
		t.Error("a host it does not name")
	}
	for _, body := range []string{"waiting_room: {auto: {in_flight: -1}}", "waiting_room: {auto: {latency: 10ms}}",
		"waiting_room: {auto: {errors: 101}}", "waiting_room: {auto: {for: 10s}}", "waiting_room: {auto: {hosts: [\"a b\"]}}"} {
		if _, err := loadYAML(t, body+"\n"); err == nil || !strings.Contains(err.Error(), "waiting_room.auto") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// waiting_room.events: each checked, a host's own (the exact name first),
// unquoted times read as written, and no two of a host at once.
func TestWaitingRoomEvents(t *testing.T) {
	c, err := loadYAML(t, `waiting_room:
  events:
    - name: sale
      host: "*.example.com"
      start: 2026-12-24T18:00:00+01:00
      end: 2026-12-24T22:00:00+01:00
      prequeue: 30m
      shuffle: true
      active: 500
      new_per_minute: -1
      queue: fifo
    - name: launch
      host: Shop.Example.com
      start: "2026-12-24T19:00:00Z"
      end: "2026-12-24T20:00:00Z"
`)
	if err != nil {
		t.Fatal(err)
	}
	o := c.RoomFor("shop.example.com")
	if len(o.Events) != 2 || o.Events[0].Name != "launch" || o.Events[1].Name != "sale" {
		t.Fatalf("events of shop: %+v", o.Events)
	}
	sale := o.Events[1]
	if !sale.Start.Equal(time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)) || sale.Prequeue != 30*time.Minute || !sale.Shuffle ||
		sale.Active != 500 || sale.NewPerMin != -1 || sale.Queue != "fifo" {
		t.Errorf("sale: %+v", sale)
	}
	if o := c.RoomFor("example.org"); len(o.Events) != 0 {
		t.Errorf("a host no event names: %+v", o.Events)
	}
	ev := func(over string) string {
		f := map[string]string{"name": "a", "host": "shop.example.com", "start": `"2026-12-24T18:00:00Z"`, "end": `"2026-12-24T19:00:00Z"`}
		for kv := range strings.SplitSeq(strings.TrimPrefix(over, ", "), ", ") {
			if k, v, ok := strings.Cut(kv, ": "); ok {
				f[k] = v
			}
		}
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(f)) {
			parts = append(parts, k+": "+f[k])
		}
		return "waiting_room:\n  events:\n    - {" + strings.Join(parts, ", ") + "}\n"
	}
	for _, body := range []string{
		ev(", name: A"), ev(", name: -a"), ev(", host: \"a b\""), ev(", start: \"2026-12-24 18:00\""), ev(", start: \"2026-12-24T18:00:00\""),
		ev(", end: \"2026-12-24T17:00:00Z\""), ev(", end: \"2027-01-24T17:00:00Z\""), ev(", prequeue: 13h"), ev(", shuffle: true"), ev(", prequeue: -1m"),
		ev(", active: -1"), ev(", new_per_minute: -2"), ev(", queue: lifo"),
		// two named alike; two of a host at once (the pre-queue counts)
		ev("") + "    - {name: a, host: blog.example.com, start: \"2026-12-24T18:00:00Z\", end: \"2026-12-24T19:00:00Z\"}\n",
		ev("") + "    - {name: b, host: shop.example.com, start: \"2026-12-24T19:30:00Z\", end: \"2026-12-24T20:00:00Z\", prequeue: 1h}\n",
	} {
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), "waiting_room.events") {
			t.Errorf("%s: %v", body, err)
		}
	}
	// Back to back is fine.
	if _, err := loadYAML(t, ev("")+"    - {name: b, host: shop.example.com, start: \"2026-12-24T19:00:00Z\", end: \"2026-12-24T20:00:00Z\"}\n"); err != nil {
		t.Error(err)
	}
}
