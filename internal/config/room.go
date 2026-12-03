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
	slices.SortFunc(c.roomHosts, func(a, b roomHost) int {
		aw, bw := strings.HasPrefix(a.pattern, "*."), strings.HasPrefix(b.pattern, "*.")
		switch {
		case aw != bw && !aw:
			return -1
		case aw != bw:
			return 1
		}
		return len(b.pattern) - len(a.pattern)
	})
	return nil
}

// RoomFor is a host's waiting room (normalized host): waiting_room.hosts'
// closest entry for it, else waiting_room.active.
func (c *Config) RoomFor(host string) room.Options {
	o := room.Options{Active: c.WaitingRoom.Active, Idle: c.WaitingRoom.Idle, NewPerMin: c.WaitingRoom.NewPerMinute, Queue: c.WaitingRoom.Queue, JSON: c.WaitingRoom.JSON}
	for _, h := range c.roomHosts {
		if HostMatches([]string{h.pattern}, host) {
			o.Active = cmp.Or(h.active, o.Active)
			o.Queue = cmp.Or(h.queue, o.Queue)
			if h.json != nil {
				o.JSON = *h.json
			}
			switch {
			case h.newPerMin < 0: // the host's own: no bound
				o.NewPerMin = 0
			case h.newPerMin > 0:
				o.NewPerMin = h.newPerMin
			}
			break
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
