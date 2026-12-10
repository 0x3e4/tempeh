package api

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/room"
)

// RoomSettings is the body of PUT /v1/rooms/settings: how many visitors a
// host takes at once while its waiting room is open, and how many may come
// in a minute. Without Host (or "all"), for every host without its own
// (waiting_room.active, new_per_minute, and Idle, waiting_room.idle); with
// one, a name or *.domain, its own (waiting_room.hosts). A number left out
// (0, or no new_per_minute) stays as it is.
type RoomSettings struct {
	Host   string `json:"host,omitempty"`
	Active int    `json:"active,omitempty"`
	// NewPerMinute: for every host, 0 is no bound; for a host, 0 takes
	// every host's and -1 is no bound.
	NewPerMinute *int   `json:"new_per_minute,omitempty"`
	Idle         string `json:"idle,omitempty"` // "5m"; for every host only
	// Queue: fifo, random or reject; "" stays as it is.
	Queue string `json:"queue,omitempty"`
	// JSON: a client asking for JSON waits too, told where it stands; nil
	// stays as it is.
	JSON *bool `json:"json,omitempty"`
}

// RoomHost is an entry of waiting_room.hosts: 0 takes every host's.
type RoomHost struct {
	Host         string `json:"host"`
	Active       int    `json:"active,omitempty"`
	NewPerMinute int    `json:"new_per_minute,omitempty"`
	Queue        string `json:"queue,omitempty"`
	JSON         *bool  `json:"json,omitempty"`
}

// RoomHostDoc is a waiting_room.hosts entry as tempeh.yaml writes it.
type RoomHostDoc struct {
	Active       int    `yaml:"active,omitempty" json:"active,omitempty"`
	NewPerMinute int    `yaml:"new_per_minute,omitempty" json:"new_per_minute,omitempty"`
	Queue        string `yaml:"queue,omitempty" json:"queue,omitempty"`
	JSON         *bool  `yaml:"json,omitempty" json:"json,omitempty"`
}

// roomHosts are waiting_room.hosts, normalized and sorted.
func roomHosts(cfg *config.Config) []RoomHost {
	out := []RoomHost{}
	for h, o := range cfg.WaitingRoom.Hosts {
		if n, ok := config.HostPattern(h); ok {
			out = append(out, RoomHost{Host: n, Active: o.Active, NewPerMinute: o.NewPerMinute, Queue: o.Queue, JSON: o.JSON})
		}
	}
	slices.SortFunc(out, func(a, b RoomHost) int { return strings.Compare(a.Host, b.Host) })
	return out
}

// roomsOffWhy is the answer to what the waiting room is asked while
// features.waiting_room is off.
const roomsOffWhy = "the waiting room is off (features.waiting_room in tempeh.yaml)"

// roomsOff answers 404 and reports true when features.waiting_room is
// off: nothing of the waiting room is read or changed then.
func (a *API) roomsOff(w http.ResponseWriter) bool {
	if a.Config().Features.WaitingRoomOn() {
		return false
	}
	writeErr(w, http.StatusNotFound, roomsOffWhy)
	return true
}

// roomsOffered offers the MCP tools of the waiting room while it is on.
func roomsOffered(a *API) bool { return a.Config().Features.WaitingRoomOn() }

// roomWritable answers the request and reports false when tempeh.yaml is
// not written here, or the waiting room is off.
func (a *API) roomWritable(w http.ResponseWriter) bool {
	if a.roomsOff(w) {
		return false
	}
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return false
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change waiting_room there")
		return false
	}
	return true
}

// setRoomSettings writes how many visitors a host takes, for every host or
// one, into tempeh.yaml and reloads: every worker with cluster.redis. A
// room open now takes the new number at once.
func (a *API) setRoomSettings(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	var req RoomSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	switch {
	case req.Active < 0 || req.Active > 10_000_000:
		writeErr(w, http.StatusBadRequest, "active: from 1 to 10000000 visitors at once")
		return
	case req.NewPerMinute != nil && (*req.NewPerMinute < -1 || *req.NewPerMinute > 10_000_000):
		writeErr(w, http.StatusBadRequest, "new_per_minute: from 0 to 10000000 visitors a minute (for a host, -1: no bound)")
		return
	case req.Queue != "" && req.Queue != queueInherit && req.Queue != room.QueueFIFO && req.Queue != room.QueueRandom && req.Queue != room.QueueReject:
		writeErr(w, http.StatusBadRequest, "queue: fifo, random or reject (for a host, inherit: every host's)")
		return
	case req.Active == 0 && req.NewPerMinute == nil && req.Idle == "" && req.Queue == "" && req.JSON == nil:
		writeErr(w, http.StatusBadRequest, "active, new_per_minute, queue, json or idle: what to change")
		return
	}
	cfg := a.Config()
	host := strings.TrimSpace(req.Host)
	var ops []ConfigOp
	if host == "" || host == "*" || strings.EqualFold(host, "all") { // as the bypass takes every host
		if req.Active != 0 {
			note(r, "active", req.Active, "before", cfg.WaitingRoom.Active)
			if req.Active != cfg.WaitingRoom.Active {
				ops = append(ops, ConfigOp{Set: []string{"waiting_room", "active"}, Value: req.Active})
			}
		}
		if n := req.NewPerMinute; n != nil {
			if *n < 0 {
				writeErr(w, http.StatusBadRequest, "new_per_minute: 0 is no bound for every host")
				return
			}
			note(r, "new_per_minute", *n, "new_per_minute_before", cfg.WaitingRoom.NewPerMinute)
			if *n != cfg.WaitingRoom.NewPerMinute {
				ops = append(ops, ConfigOp{Set: []string{"waiting_room", "new_per_minute"}, Value: *n})
			}
		}
		if j := req.JSON; j != nil {
			note(r, "json", *j, "json_before", cfg.WaitingRoom.JSON)
			if *j != cfg.WaitingRoom.JSON {
				ops = append(ops, ConfigOp{Set: []string{"waiting_room", "json"}, Value: *j})
			}
		}
		if req.Queue == queueInherit {
			writeErr(w, http.StatusBadRequest, "queue: inherit is for a host's own entry")
			return
		}
		if req.Queue != "" {
			note(r, "queue", req.Queue, "queue_before", cfg.WaitingRoom.Queue)
			if req.Queue != cmp.Or(cfg.WaitingRoom.Queue, room.QueueFIFO) {
				ops = append(ops, ConfigOp{Set: []string{"waiting_room", "queue"}, Value: req.Queue})
			}
		}
		if req.Idle != "" {
			d, err := time.ParseDuration(req.Idle)
			if err != nil || d < time.Minute || d > 24*time.Hour {
				writeErr(w, http.StatusBadRequest, "idle: from 1m to 24h, such as 5m")
				return
			}
			note(r, "idle", d.String(), "idle_before", cfg.WaitingRoom.Idle.String())
			if d != cfg.WaitingRoom.Idle {
				ops = append(ops, ConfigOp{Set: []string{"waiting_room", "idle"}, Value: shortDuration(d)})
			}
		}
	} else {
		if req.Idle != "" {
			writeErr(w, http.StatusBadRequest, "idle: for every host only (waiting_room.idle)")
			return
		}
		p, ok := config.HostPattern(host)
		if !ok {
			writeErr(w, http.StatusBadRequest, "host: a host name, an address, *.domain or all")
			return
		}
		// The entry as it is, with what the request changes: a number left
		// out stays.
		var was RoomHostDoc
		for _, h := range roomHosts(cfg) {
			if h.Host == p {
				was = RoomHostDoc{Active: h.Active, NewPerMinute: h.NewPerMinute, Queue: h.Queue, JSON: h.JSON}
			}
		}
		now := was
		if req.Active != 0 {
			now.Active = req.Active
		}
		if req.NewPerMinute != nil {
			now.NewPerMinute = *req.NewPerMinute
		}
		if req.JSON != nil {
			now.JSON = req.JSON
		}
		if req.Queue != "" {
			now.Queue = req.Queue
			if req.Queue == queueInherit {
				now.Queue = "" // every host's again
			}
		}
		note(r, "host", p, "active", now.Active, "new_per_minute", now.NewPerMinute, "queue", now.Queue, "json", jsonText(now.JSON),
			"before", fmt.Sprintf("active %d, new_per_minute %d, queue %q, json %s", was.Active, was.NewPerMinute, was.Queue, jsonText(was.JSON)))
		switch {
		case now.empty():
			writeErr(w, http.StatusBadRequest, "a host's own entry sets active, new_per_minute, queue, json or more of them: DELETE it to take every host's")
			return
		case !now.same(was):
			ops = append(ops, ConfigOp{Set: []string{"waiting_room", "hosts", p}, KeyHost: true, Shape: ShapeRoomHost, Value: now})
		}
	}
	if len(ops) == 0 {
		a.roomsReport(w, r)
		return
	}
	if !a.roomWritable(w) || !a.inFile(w, r, ops...) {
		return
	}
	a.roomsReport(w, r)
}

// removeRoomHost takes a host's entry out of waiting_room.hosts: it takes
// waiting_room.active again.
func (a *API) removeRoomHost(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	p, ok := config.HostPattern(r.PathValue("host"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "host: a host name, an address or *.domain")
		return
	}
	note(r, "host", p)
	hosts := roomHosts(a.Config())
	if !slices.ContainsFunc(hosts, func(h RoomHost) bool { return h.Host == p }) {
		writeErr(w, http.StatusNotFound, "waiting_room.hosts has no entry for "+p)
		return
	}
	op := ConfigOp{Delete: []string{"waiting_room", "hosts", p}, KeyHost: true}
	if len(hosts) == 1 {
		op = ConfigOp{Delete: []string{"waiting_room", "hosts"}} // the last: no empty hosts: {} left behind
	}
	if !a.roomWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.roomsReport(w, r)
}

// shortDuration writes d as a person would: 5m, 1h30m, 90s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// queueInherit, as a host's queue, takes its own out: every host's again.
const queueInherit = "inherit"

// empty reports whether a host's entry sets nothing of its own.
func (d RoomHostDoc) empty() bool {
	return d.Active == 0 && d.NewPerMinute == 0 && d.Queue == "" && d.JSON == nil
}

// same reports whether two entries set the same.
func (d RoomHostDoc) same(o RoomHostDoc) bool {
	return d.Active == o.Active && d.NewPerMinute == o.NewPerMinute && d.Queue == o.Queue &&
		(d.JSON == nil) == (o.JSON == nil) && (d.JSON == nil || *d.JSON == *o.JSON)
}

// jsonText is a host's json as the audit log says it.
func jsonText(b *bool) string {
	if b == nil {
		return "every host's"
	}
	return fmt.Sprint(*b)
}
