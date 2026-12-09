package config

import (
	"cmp"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/room"
)

// RoomPaths is an entry of waiting_room.rooms: a room of its own for some
// paths of a host, with a queue and numbers of its own. It is open while
// the host's room is (a person, waiting_room.auto, an event of the host),
// while an event names it, or, with Always, all the time: a gate that
// makes visitors wait only once it is full.
type RoomPaths struct {
	Name string `yaml:"name"`
	Host string `yaml:"host"` // a host name, an address or *.domain
	// Paths: /checkout, /checkout/**, /shop/*/pay; ** only at the end.
	Paths  []string `yaml:"paths"`
	Always bool     `yaml:"always"`
	// The room's own numbers; 0 ("", unset) takes waiting_room's,
	// new_per_minute -1 is no bound.
	Active       int    `yaml:"active"`
	NewPerMinute int    `yaml:"new_per_minute"`
	Queue        string `yaml:"queue"`
	JSON         *bool  `yaml:"json"`
}

// Bounds of waiting_room.rooms and waiting_room.except.
const (
	MaxRooms      = 100
	MaxRoomPaths  = 20
	MaxRoomExcept = 50
)

type roomPaths struct {
	RoomPaths
	pattern string     // Host, normalized
	paths   [][]string // Paths, as segments, lower case
}

// pathSegs reads a path pattern as segments, case folded with lower
// (foldCase): what roomPaths (lower) and except (as written) match against
// (roomSegs).
func pathSegs(p string, lower bool) ([]string, error) {
	if !strings.HasPrefix(p, "/") || len(p) > 256 {
		return nil, fmt.Errorf("%q: a path from /, up to 256 characters", p)
	}
	if strings.ContainsAny(p, "?#;\\") || path.Clean(p) != p {
		return nil, fmt.Errorf("%q: a clean path, without ?, #, ; or \\", p)
	}
	if lower {
		p = foldCase(p)
	}
	segs := strings.Split(p[1:], "/")
	for j, s := range segs {
		if s == "**" && j != len(segs)-1 {
			return nil, fmt.Errorf("%q: ** only at the end", p)
		}
		if _, err := path.Match(s, ""); err != nil {
			return nil, fmt.Errorf("%q: %w", p, err)
		}
	}
	return segs, nil
}

// foldCase folds case as an upstream that routes without it may: to lower
// case by way of upper, so "ſ" (long s) is "s" and "K" (Kelvin) "k", as
// engine.EndpointPath does.
func foldCase(s string) string { return strings.ToLower(strings.ToUpper(s)) }

// roomSegs is the path of a request as rooms match it, in the two readings
// an upstream may give it, case folded: // and \ as one /, escapes undone
// again (an upstream that decodes twice reads %252e as .), dot segments
// resolved and ; parameters cut from each segment. Most servers resolve
// the dots first, and read /checkout/..;/x as a /checkout path; Tomcat,
// Jetty and Spring cut the parameters first, and read /x/..;/checkout/pay
// as /checkout/pay (engine.EndpointPath). A path is in a room when either
// reading is, so no spelling of a path an upstream takes for another goes
// past the room that path is in. clean reports whether the path was so
// already: only such a path may be one of waiting_room.except.
func roomSegs(p string) (readings [2][]string, clean bool) {
	q := p
	for range 4 {
		u, err := url.PathUnescape(q)
		if err != nil || u == q {
			break
		}
		q = u
	}
	unescaped := !strings.Contains(p, "%") // no % at all, a bad escape neither
	q = strings.ReplaceAll(q, "\\", "/")
	if !strings.HasPrefix(q, "/") {
		q = "/" + q
	}
	f := foldCase(q)
	dotsFirst := strings.Split(path.Clean(f)[1:], "/")
	for i, s := range dotsFirst {
		dotsFirst[i], _, _ = strings.Cut(s, ";")
	}
	cut := strings.Contains(f, ";")
	readings = [2][]string{dotsFirst, dotsFirst}
	if cut {
		segs := strings.Split(f, "/")
		for i, s := range segs {
			segs[i], _, _ = strings.Cut(s, ";")
		}
		readings[1] = strings.Split(path.Clean(strings.Join(segs, "/"))[1:], "/")
	}
	return readings, unescaped && !cut && q == p && (p == "/" || path.Clean(p) == strings.TrimSuffix(p, "/"))
}

// loadRooms checks waiting_room.rooms and waiting_room.except.
func (c *Config) loadRooms() error {
	w := &c.WaitingRoom
	if len(w.Rooms) > MaxRooms {
		return fmt.Errorf("waiting_room.rooms: up to %d, got %d", MaxRooms, len(w.Rooms))
	}
	c.roomPaths = nil
	names := map[string]bool{}
	for _, r := range w.Rooms {
		rp, err := r.check()
		if err != nil {
			return fmt.Errorf("waiting_room.rooms: %w", err)
		}
		if names[r.Name] {
			return fmt.Errorf("waiting_room.rooms: two are named %s", r.Name)
		}
		names[r.Name] = true
		if n := w.Cookie + "_" + r.Name; n == c.Challenge.Cookie || n == c.VisitorCookie.Name {
			return fmt.Errorf("waiting_room.rooms: %s: its cookie %s is another of tempeh's", r.Name, n)
		}
		c.roomPaths = append(c.roomPaths, rp)
	}
	// The exact names first, then the longest *.domain; among a host's, as
	// listed: the first that holds a path takes it.
	slices.SortStableFunc(c.roomPaths, func(a, b roomPaths) int { return closestFirst(a.pattern, b.pattern) })
	if len(w.Except) > MaxRoomExcept {
		return fmt.Errorf("waiting_room.except: up to %d, got %d", MaxRoomExcept, len(w.Except))
	}
	c.roomExcept = nil
	for _, p := range w.Except {
		segs, err := pathSegs(p, false)
		if err != nil {
			return fmt.Errorf("waiting_room.except: %w", err)
		}
		c.roomExcept = append(c.roomExcept, segs)
	}
	return nil
}

func (r RoomPaths) check() (roomPaths, error) {
	rp := roomPaths{RoomPaths: r}
	if !RoomEventName(r.Name) {
		return rp, fmt.Errorf("name %q: lower-case letters, digits, - and _, up to 64", r.Name)
	}
	p, ok := HostPattern(r.Host)
	if !ok {
		return rp, fmt.Errorf("%s: host %q is not a host name, an address or *.domain", r.Name, r.Host)
	}
	rp.pattern = p
	if r.Always && strings.HasPrefix(p, "*.") {
		// A queue per host: open all the time on *.domain, anyone could
		// make queues without end by naming hosts.
		return rp, fmt.Errorf("%s: always needs a host name or an address, not %s", r.Name, r.Host)
	}
	if len(r.Paths) == 0 || len(r.Paths) > MaxRoomPaths {
		return rp, fmt.Errorf("%s: paths, 1 to %d", r.Name, MaxRoomPaths)
	}
	for _, s := range r.Paths {
		segs, err := pathSegs(s, true)
		if err != nil {
			return rp, fmt.Errorf("%s: paths: %w", r.Name, err)
		}
		rp.paths = append(rp.paths, segs)
	}
	switch {
	case r.Active < 0 || r.Active > 10_000_000:
		return rp, fmt.Errorf("%s: active from 1 to 10000000 (0: waiting_room.active), got %d", r.Name, r.Active)
	case r.NewPerMinute < -1 || r.NewPerMinute > 10_000_000:
		return rp, fmt.Errorf("%s: new_per_minute from 1 to 10000000 (0: waiting_room.new_per_minute, -1: no bound), got %d", r.Name, r.NewPerMinute)
	case !validQueue(r.Queue):
		return rp, fmt.Errorf("%s: queue fifo, random or reject, got %q", r.Name, r.Queue)
	}
	return rp, nil
}

// RoomKey is the room a request for p at host is in: host's own, or one
// of waiting_room.rooms (host/name, RoomKeyOf); always whether that one is
// open all the time; except whether the path waits in no room at all.
// encoded: p, as sent, was escaped otherwise than plain (url.URL.RawPath),
// %2F for a / say: matched by what it means, but never one of except.
func (c *Config) RoomKey(host, p string, encoded bool) (key string, always, except bool) {
	if len(c.roomPaths) == 0 && len(c.roomExcept) == 0 {
		return host, false, false
	}
	readings, clean := roomSegs(p)
	if clean && !encoded {
		// As written, case and all: a path an upstream may take for
		// another is in the room it means.
		exact := strings.Split(path.Clean(p)[1:], "/")
		for _, e := range c.roomExcept {
			if segsMatch(e, exact) {
				return host, false, true
			}
		}
	}
	for _, r := range c.roomPaths {
		if !HostMatches([]string{r.pattern}, host) {
			continue
		}
		for _, ps := range r.paths {
			if segsMatch(ps, readings[0]) || segsMatch(ps, readings[1]) {
				return RoomKeyOf(host, r.Name), r.Always, false
			}
		}
	}
	return host, false, false
}

// RoomKeyOf is room.KeyOf: host/name, host with no name.
func RoomKeyOf(host, name string) string { return room.KeyOf(host, name) }

// SplitRoomKey is room.SplitKey.
func SplitRoomKey(key string) (host, name string) { return room.SplitKey(key) }

// roomNamed is the room of waiting_room.rooms named name that host is
// in, if any.
func (c *Config) roomNamed(host, name string) (roomPaths, bool) {
	for _, r := range c.roomPaths {
		if r.Name == name && HostMatches([]string{r.pattern}, host) {
			return r, true
		}
	}
	return roomPaths{}, false
}

// CheckRoomsChange checks rooms and except as the config c would take
// them in place of waiting_room.rooms and .except: each one, their
// cookies against tempeh's others, and the events that name a room (one
// gone, or of another host now, is refused). What the API checks before
// it writes them; c nil checks the rooms alone.
func CheckRoomsChange(c *Config, rooms []RoomPaths, except []string) error {
	n := &Config{}
	n.WaitingRoom.Cookie = DefaultRoomCookie
	var events []RoomEvent
	if c != nil {
		n.Challenge.Cookie, n.VisitorCookie.Name = c.Challenge.Cookie, c.VisitorCookie.Name
		n.WaitingRoom.Cookie = cmp.Or(c.WaitingRoom.Cookie, DefaultRoomCookie)
		events = c.WaitingRoom.Events
	}
	n.WaitingRoom.Rooms, n.WaitingRoom.Except = rooms, except
	if err := n.loadRooms(); err != nil {
		return err
	}
	if _, err := checkRoomEvents(events, rooms); err != nil {
		return fmt.Errorf("waiting_room.events: %w", err)
	}
	return nil
}
