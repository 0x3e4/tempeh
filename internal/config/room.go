package config

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/room"
)

// Defaults of the waiting room.
const (
	DefaultRoomActive = 1000
	DefaultRoomIdle   = 5 * time.Minute
	DefaultRoomCookie = "tempeh_room"
)

type roomHost struct {
	pattern string // a host name or *.domain, normalized
	active  int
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
	case !validCookieName(w.Cookie):
		return fmt.Errorf("waiting_room.cookie: %q is not a cookie name", w.Cookie)
	}
	c.roomHosts = nil
	for h, o := range w.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("waiting_room.hosts: %q is not a host name, an address or *.domain", h)
		}
		if o.Active < 1 || o.Active > 10_000_000 {
			return fmt.Errorf("waiting_room.hosts[%s].active: from 1 to 10000000, got %d", h, o.Active)
		}
		c.roomHosts = append(c.roomHosts, roomHost{n, o.Active})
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
	o := room.Options{Active: c.WaitingRoom.Active, Idle: c.WaitingRoom.Idle}
	for _, h := range c.roomHosts {
		if HostMatches([]string{h.pattern}, host) {
			o.Active = h.active
			break
		}
	}
	return o
}

// validCookieName: a token, as a cookie's name must be.
func validCookieName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	c := http.Cookie{Name: s, Value: "x"}
	return c.Valid() == nil
}
