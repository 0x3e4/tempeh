package config

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/room"
)

// Defaults of the waiting room.
const (
	DefaultRoomActive  = 1000
	DefaultRoomIdle    = 5 * time.Minute
	DefaultRoomCookie  = "tempeh_room"
	DefaultRoomAutoFor = 10 * time.Minute
)

type roomHost struct {
	pattern   string // a host name or *.domain, normalized
	active    int    // 0: waiting_room.active
	newPerMin int    // 0: waiting_room.new_per_minute; -1: no bound
	queue     string // "": waiting_room.queue
	json      *bool  // nil: waiting_room.json
}

// loadWaitingRoom checks waiting_room and fills in its defaults.
func (c *Config) loadWaitingRoom() error {
	w := &c.WaitingRoom
	if w.Active == 0 {
		w.Active = DefaultRoomActive
	}
	if w.Idle == 0 {
		w.Idle = DefaultRoomIdle
	}
	if w.Cookie == "" {
		w.Cookie = DefaultRoomCookie
	}
	switch {
	case w.Active < 1 || w.Active > 10_000_000:
		return fmt.Errorf("waiting_room.active: from 1 to 10000000, got %d", w.Active)
	case w.Idle < time.Minute || w.Idle > 24*time.Hour:
		return fmt.Errorf("waiting_room.idle: from 1m to 24h, got %s", w.Idle)
	case !validQueue(w.Queue):
		return fmt.Errorf("waiting_room.queue: fifo, random or reject, got %q", w.Queue)
	case w.NewPerMinute < 0 || w.NewPerMinute > 10_000_000:
		return fmt.Errorf("waiting_room.new_per_minute: from 0 (no bound) to 10000000, got %d", w.NewPerMinute)
	case !validCookieName(w.Cookie):
		return fmt.Errorf("waiting_room.cookie: %q is not a cookie name", w.Cookie)
	}
	a := &w.Auto
	if a.For == 0 {
		a.For = DefaultRoomAutoFor
	}
	switch {
	case a.InFlight < 0 || a.InFlight > 1_000_000:
		return fmt.Errorf("waiting_room.auto.in_flight: from 0 (off) to 1000000, got %d", a.InFlight)
	case a.Latency != 0 && (a.Latency < 100*time.Millisecond || a.Latency > 5*time.Minute):
		return fmt.Errorf("waiting_room.auto.latency: 0s (off), or from 100ms to 5m, got %s", a.Latency)
	case a.Errors < 0 || a.Errors > 100:
		return fmt.Errorf("waiting_room.auto.errors: a percent from 0 (off) to 100, got %d", a.Errors)
	case a.For < time.Minute || a.For > 24*time.Hour:
		return fmt.Errorf("waiting_room.auto.for: from 1m to 24h, got %s", a.For)
	}
	c.roomAuto = nil
	for _, h := range a.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("waiting_room.auto.hosts: %q is not a host name, an address or *.domain", h)
		}
		c.roomAuto = append(c.roomAuto, n)
	}
	c.roomHosts = nil
	seen := map[string]string{}
	for h, o := range w.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("waiting_room.hosts: %q is not a host name, an address or *.domain", h)
		}
		if other, dup := seen[n]; dup {
			// Which of the two decides would change with every reload.
			return fmt.Errorf("waiting_room.hosts: %q and %q are the same host: keep one", other, h)
		}
		seen[n] = h
		switch {
		case o.Active < 0 || o.Active > 10_000_000:
			return fmt.Errorf("waiting_room.hosts[%s].active: from 1 to 10000000 (0: waiting_room.active), got %d", h, o.Active)
		case o.NewPerMinute < -1 || o.NewPerMinute > 10_000_000:
			return fmt.Errorf("waiting_room.hosts[%s].new_per_minute: from 1 to 10000000 (0: waiting_room.new_per_minute, -1: no bound), got %d", h, o.NewPerMinute)
		case !validQueue(o.Queue):
			return fmt.Errorf("waiting_room.hosts[%s].queue: fifo, random or reject, got %q", h, o.Queue)
		case o.Active == 0 && o.NewPerMinute == 0 && o.Queue == "" && o.JSON == nil:
			return fmt.Errorf("waiting_room.hosts[%s]: active, new_per_minute, queue, json or more of them", h)
		}
		c.roomHosts = append(c.roomHosts, roomHost{n, o.Active, o.NewPerMinute, o.Queue, o.JSON})
	}
	// The exact names first, then the longest *.domain: the closest wins.
	slices.SortFunc(c.roomHosts, func(a, b roomHost) int { return closestFirst(a.pattern, b.pattern) })
	if err := c.loadRooms(); err != nil {
		return err
	}
	return c.loadRoomEvents()
}

// closestFirst orders host patterns: the exact names first, then the
// longest *.domain.
func closestFirst(a, b string) int {
	aw, bw := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*.")
	switch {
	case aw != bw && !aw:
		return -1
	case aw != bw:
		return 1
	}
	return len(b) - len(a)
}

// RoomEvent is an entry of waiting_room.events: a host's room set for a
// time (room.Event).
type RoomEvent struct {
	Name string `yaml:"name"`
	Host string `yaml:"host"` // a host name, an address or *.domain
	// Start and End, RFC 3339 with the offset: 2026-12-24T18:00:00+01:00.
	Start string `yaml:"start"`
	End   string `yaml:"end"`
	// Prequeue: this long before Start the room opens, and those who come
	// wait for it; 0, none.
	Prequeue time.Duration `yaml:"prequeue"`
	// Shuffle: the order of those who came before Start is drawn at Start.
	Shuffle bool `yaml:"shuffle"`
	// The event's own numbers; 0 ("") takes the host's, new_per_minute -1
	// is no bound.
	Active       int    `yaml:"active"`
	NewPerMinute int    `yaml:"new_per_minute"`
	Queue        string `yaml:"queue"`
	// Room names one of waiting_room.rooms, of the same host: the event is
	// that room's, not the host's.
	Room string `yaml:"room"`
}

type roomEvent struct {
	pattern string
	room    string // one of waiting_room.rooms; "": the host's own
	event   room.Event
}

// Bounds of waiting_room.events.
const (
	MaxRoomEvents      = 100
	MaxRoomEventLength = 7 * 24 * time.Hour
	MaxRoomPrequeue    = 12 * time.Hour
)

// RoomEventName: a name an event is known by, as the dashboard and the
// API take it.
func RoomEventName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '-' || r == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

// Check checks an event, as waiting_room.events takes it, and returns it
// with its host normalized.
func (e RoomEvent) Check() (pattern string, ev room.Event, err error) {
	if !RoomEventName(e.Name) {
		return "", ev, fmt.Errorf("name %q: lower-case letters, digits, - and _, up to 64", e.Name)
	}
	pattern, ok := HostPattern(e.Host)
	if !ok {
		return "", ev, fmt.Errorf("%s: host %q is not a host name, an address or *.domain", e.Name, e.Host)
	}
	start, err1 := time.Parse(time.RFC3339, e.Start)
	end, err2 := time.Parse(time.RFC3339, e.End)
	switch {
	case err1 != nil:
		return "", ev, fmt.Errorf("%s: start %q: a time with its offset, such as 2026-12-24T18:00:00+01:00", e.Name, e.Start)
	case err2 != nil:
		return "", ev, fmt.Errorf("%s: end %q: a time with its offset, such as 2026-12-24T22:00:00+01:00", e.Name, e.End)
	case !end.After(start):
		return "", ev, fmt.Errorf("%s: end before start", e.Name)
	case end.Sub(start) > MaxRoomEventLength:
		return "", ev, fmt.Errorf("%s: up to 7 days from start to end", e.Name)
	case e.Prequeue < 0 || e.Prequeue > MaxRoomPrequeue:
		return "", ev, fmt.Errorf("%s: prequeue from 0 (none) to 12h, got %s", e.Name, e.Prequeue)
	case e.Shuffle && e.Prequeue == 0:
		// Nobody waits for it before the start but a queue of before: its
		// order is not the event's to draw.
		return "", ev, fmt.Errorf("%s: shuffle draws the order of the pre-queue: it needs a prequeue", e.Name)
	case e.Active < 0 || e.Active > 10_000_000:
		return "", ev, fmt.Errorf("%s: active from 1 to 10000000 (0: the host's), got %d", e.Name, e.Active)
	case e.NewPerMinute < -1 || e.NewPerMinute > 10_000_000:
		return "", ev, fmt.Errorf("%s: new_per_minute from 1 to 10000000 (0: the host's, -1: no bound), got %d", e.Name, e.NewPerMinute)
	case !validQueue(e.Queue):
		return "", ev, fmt.Errorf("%s: queue fifo, random or reject, got %q", e.Name, e.Queue)
	}
	return pattern, room.Event{Name: e.Name, Start: start, End: end, Prequeue: e.Prequeue, Shuffle: e.Shuffle,
		Active: e.Active, NewPerMin: e.NewPerMinute, Queue: e.Queue}, nil
}

// loadRoomEvents checks waiting_room.events: each, the names one each,
// and no two of the same host at once, as which would hold the room would
// be a matter of order.
func (c *Config) loadRoomEvents() error {
	evs, err := checkRoomEvents(c.WaitingRoom.Events, c.WaitingRoom.Rooms)
	if err != nil {
		return fmt.Errorf("waiting_room.events: %w", err)
	}
	c.roomEvents = evs
	return nil
}

// CheckRoomEvents checks events as waiting_room.events takes them, with
// the rooms of waiting_room.rooms: what the API checks before it writes
// them.
func CheckRoomEvents(events []RoomEvent, rooms []RoomPaths) error {
	_, err := checkRoomEvents(events, rooms)
	return err
}

func checkRoomEvents(events []RoomEvent, rooms []RoomPaths) ([]roomEvent, error) {
	if len(events) > MaxRoomEvents {
		return nil, fmt.Errorf("up to %d, got %d: take out those that are over", MaxRoomEvents, len(events))
	}
	var out []roomEvent
	names := map[string]bool{}
	for _, e := range events {
		p, ev, err := e.Check()
		if err != nil {
			return nil, err
		}
		if names[ev.Name] {
			return nil, fmt.Errorf("two are named %s", ev.Name)
		}
		names[ev.Name] = true
		if e.Room != "" {
			i := slices.IndexFunc(rooms, func(r RoomPaths) bool { return r.Name == e.Room })
			if i < 0 {
				return nil, fmt.Errorf("%s: room %s is not one of waiting_room.rooms", ev.Name, e.Room)
			}
			if rp, ok := HostPattern(rooms[i].Host); !ok || rp != p {
				return nil, fmt.Errorf("%s: host %s is not the one of room %s (%s)", ev.Name, p, e.Room, rooms[i].Host)
			}
		}
		for _, o := range out {
			if o.pattern == p && o.room == e.Room && ev.Opens().Before(o.event.End) && o.event.Opens().Before(ev.End) {
				return nil, fmt.Errorf("%s and %s hold %s at the same time", o.event.Name, ev.Name, RoomKeyOf(p, e.Room))
			}
		}
		out = append(out, roomEvent{p, e.Room, ev})
	}
	slices.SortStableFunc(out, func(a, b roomEvent) int {
		if d := closestFirst(a.pattern, b.pattern); d != 0 {
			return d
		}
		return a.event.Start.Compare(b.event.Start)
	})
	return out, nil
}

// RoomFor is a host's waiting room (normalized host): waiting_room.hosts'
// closest entry for it, else waiting_room.active.
func (c *Config) RoomFor(key string) room.Options {
	o := room.Options{Active: c.WaitingRoom.Active, Idle: c.WaitingRoom.Idle, NewPerMin: c.WaitingRoom.NewPerMinute, Queue: c.WaitingRoom.Queue, JSON: c.WaitingRoom.JSON}
	own := func(active, newPerMin int, queue string, json *bool) {
		o.Active = cmp.Or(active, o.Active)
		o.Queue = cmp.Or(queue, o.Queue)
		if json != nil {
			o.JSON = *json
		}
		switch {
		case newPerMin < 0: // its own: no bound
			o.NewPerMin = 0
		case newPerMin > 0:
			o.NewPerMin = newPerMin
		}
	}
	// A room of waiting_room.rooms takes its own numbers over
	// waiting_room's, not the host's: those are for the host's room.
	host, name := SplitRoomKey(key)
	if name != "" {
		if r, ok := c.roomNamed(host, name); ok {
			own(r.Active, r.NewPerMinute, r.Queue, r.JSON)
		}
	} else {
		for _, h := range c.roomHosts {
			if HostMatches([]string{h.pattern}, host) {
				own(h.active, h.newPerMin, h.queue, h.json)
				break
			}
		}
	}
	for _, e := range c.roomEvents {
		if e.room == name && HostMatches([]string{e.pattern}, host) {
			o.Events = append(o.Events, e.event)
		}
	}
	return o
}

// validQueue: how a waiting room lets those who wait in, or "" for the
// default.
func validQueue(q string) bool {
	return q == "" || q == room.QueueFIFO || q == room.QueueRandom || q == room.QueueReject
}

// validCookieName: a token, as a cookie's name must be.
func validCookieName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	c := http.Cookie{Name: s, Value: "x"}
	return c.Valid() == nil
}

// RoomAuto is when a host's waiting room opens by itself, and whether it
// does for host (normalized): waiting_room.auto, and its hosts.
func (c *Config) RoomAuto(host string) (room.Auto, bool) {
	a := c.WaitingRoom.Auto.Auto
	return a, a.On() && (len(c.roomAuto) == 0 || HostMatches(c.roomAuto, host))
}
