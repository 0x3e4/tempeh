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

// waiting_room.rooms: a path is in the first room of its host that holds
// it, however it is spelled; except holds only a path as written.
func TestWaitingRoomPaths(t *testing.T) {
	c, err := loadYAML(t, `waiting_room:
  active: 500
  new_per_minute: 100
  hosts:
    shop.example.com: {active: 50}
  rooms:
    - {name: pay, host: "*.example.com", paths: [/checkout/pay], active: 2}
    - {name: checkout, host: shop.example.com, paths: [/Checkout/**, /cart], always: true, active: 10, new_per_minute: -1, queue: random, json: true}
    - {name: shop-wide, host: "*.example.com", paths: [/checkout/**, /shop/*/buy]}
  except: [/checkout/Ping, /assets/**]
  events:
    - {name: sale, host: shop.example.com, room: checkout, start: "2026-12-24T18:00:00Z", end: "2026-12-24T19:00:00Z"}
    - {name: launch, host: shop.example.com, start: "2026-12-24T18:00:00Z", end: "2026-12-24T19:00:00Z"}
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, path string
		encoded    bool
		key        string
		always     bool
		except     bool
	}{
		// The exact host's rooms first, then *.domain's; among a host's, as listed.
		{"shop.example.com", "/checkout/pay", false, "shop.example.com/checkout", true, false},
		{"blog.example.com", "/checkout/pay", false, "blog.example.com/pay", false, false},
		{"blog.example.com", "/checkout", false, "blog.example.com/shop-wide", false, false},
		{"shop.example.com", "/checkout", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/cart", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/cart/x", false, "shop.example.com", false, false},
		{"shop.example.com", "/carts", false, "shop.example.com", false, false},
		{"shop.example.com", "/", false, "shop.example.com", false, false},
		{"shop.example.com", "/shop/a/buy", false, "shop.example.com/shop-wide", false, false},
		{"example.org", "/checkout/pay", false, "example.org", false, false},
		// Spelled otherwise, the same room.
		{"shop.example.com", "//checkout/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/CHECKOUT/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/x/../checkout/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/cart;jsessionid=1", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "\\checkout\\pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/cart/", false, "shop.example.com/checkout", true, false},
		// Parameters cut before the dots, as Tomcat and Jetty read them, and
		// after, as most servers do: in the room either way.
		{"shop.example.com", "/x/..;/checkout/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/assets/..;x=1/checkout/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/x/..;jsessionid=1/cart", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/checkout/..;/public", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/checkout/..;x/admin", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/x/%2e%2e;/checkout/pay", false, "shop.example.com/checkout", true, false},
		// Case folded by way of upper: "ſ" (long s) is s, "K" (Kelvin) k.
		{"shop.example.com", "/%C5%BFhop/a/buy", false, "shop.example.com/shop-wide", false, false},
		{"shop.example.com", "/cartK", false, "shop.example.com", false, false},
		{"shop.example.com", "/checKout/pay", false, "shop.example.com/checkout", true, false},
		// Escaped once more than Go undid, for an upstream that decodes twice.
		{"shop.example.com", "/check%6fut/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/check%256fut/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/assets/%2e%2e/checkout/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/assets/%zz", false, "shop.example.com", false, false},
		// Except: as written only, on every host.
		{"shop.example.com", "/checkout/Ping", false, "shop.example.com", false, true},
		{"shop.example.com", "/checkout/Ping/", false, "shop.example.com", false, true},
		{"example.org", "/assets/app.js", false, "example.org", false, true},
		{"shop.example.com", "/checkout/ping", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/checkout/Ping", true, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/checkout/./Ping", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/checkout//Ping", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/checkout/Ping;x", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "/assets/../checkout/pay", false, "shop.example.com/checkout", true, false},
		{"shop.example.com", "\\assets\\app.js", false, "shop.example.com", false, false},
	} {
		key, always, except := c.RoomKey(tc.host, tc.path, tc.encoded)
		if key != tc.key || always != tc.always || except != tc.except {
			t.Errorf("%s %s (encoded %v): %q %v %v, want %q %v %v", tc.host, tc.path, tc.encoded, key, always, except, tc.key, tc.always, tc.except)
		}
	}
	// A room's own numbers over waiting_room's, never the host's; its own
	// events, not the host's room's.
	o := c.RoomFor("shop.example.com/checkout")
	if o.Active != 10 || o.NewPerMin != 0 || o.Queue != "random" || !o.JSON || len(o.Events) != 1 || o.Events[0].Name != "sale" {
		t.Errorf("checkout: %+v", o)
	}
	if o := c.RoomFor("blog.example.com/shop-wide"); o.Active != 500 || o.NewPerMin != 100 || len(o.Events) != 0 {
		t.Errorf("shop-wide: %+v", o)
	}
	if o := c.RoomFor("shop.example.com"); o.Active != 50 || len(o.Events) != 1 || o.Events[0].Name != "launch" {
		t.Errorf("the host's: %+v", o)
	}
	if o := c.RoomFor("example.org/checkout"); o.Active != 500 {
		t.Errorf("a room the host is not in: %+v", o)
	}
	room := func(r string) string { return "waiting_room:\n  rooms:\n    - " + r + "\n" }
	for _, body := range []string{
		room("{name: A, host: shop.example.com, paths: [/a]}"), room("{name: a, host: \"a b\", paths: [/a]}"),
		room("{name: a, host: shop.example.com, paths: []}"), room("{name: a, host: shop.example.com, paths: [a]}"),
		room("{name: a, host: shop.example.com, paths: [/a/../b]}"), room("{name: a, host: shop.example.com, paths: [/a/]}"),
		room("{name: a, host: shop.example.com, paths: [\"/a?b\"]}"), room("{name: a, host: shop.example.com, paths: [/a;b]}"),
		room("{name: a, host: shop.example.com, paths: [/**/a]}"), room("{name: a, host: shop.example.com, paths: [\"/[a\"]}"),
		room("{name: a, host: shop.example.com, paths: [/a], active: -1}"), room("{name: a, host: shop.example.com, paths: [/a], new_per_minute: -2}"),
		room("{name: a, host: shop.example.com, paths: [/a], queue: lifo}"),
		room("{name: a, host: \"*.example.com\", paths: [/a], always: true}"),                                   // a queue a host named, without end
		"waiting_room:\n  cookie: tempeh\n  rooms:\n    - {name: visit, host: shop.example.com, paths: [/a]}\n", // tempeh_visit
		room("{name: a, host: shop.example.com, paths: [/a]}\n    - {name: a, host: blog.example.com, paths: [/b]}"),
		"waiting_room:\n  except: [assets]\n", "waiting_room:\n  except: [/a//b]\n",
	} {
		if _, err := loadYAML(t, body); err == nil || !strings.Contains(err.Error(), "waiting_room.") {
			t.Errorf("%s: %v", body, err)
		}
	}
	// An event's room: one of rooms, for the same host; two at once in one
	// room clash, in two rooms (or a room and the host's) they do not.
	rooms := "waiting_room:\n  rooms:\n    - {name: pay, host: shop.example.com, paths: [/pay]}\n    - {name: cart, host: shop.example.com, paths: [/cart]}\n  events:\n"
	at := ", start: \"2026-12-24T18:00:00Z\", end: \"2026-12-24T19:00:00Z\"}\n"
	for _, events := range []string{
		"    - {name: a, host: shop.example.com, room: none" + at,
		"    - {name: a, host: blog.example.com, room: pay" + at,
		"    - {name: a, host: \"*.example.com\", room: pay" + at,
		"    - {name: a, host: shop.example.com, room: pay" + at + "    - {name: b, host: shop.example.com, room: pay" + at,
	} {
		if _, err := loadYAML(t, rooms+events); err == nil || !strings.Contains(err.Error(), "waiting_room.events") {
			t.Errorf("%s: %v", events, err)
		}
	}
	if _, err := loadYAML(t, rooms+"    - {name: a, host: shop.example.com, room: pay"+at+"    - {name: b, host: shop.example.com, room: cart"+at+
		"    - {name: c, host: shop.example.com"+at); err != nil {
		t.Error(err)
	}
}
