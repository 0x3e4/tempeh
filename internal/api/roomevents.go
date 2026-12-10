package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// RoomEvent is an event of waiting_room.events, as GET /v1/rooms lists it
// and PUT /v1/rooms/events/{name} takes it: a host's room set for a time.
type RoomEvent struct {
	Name  string `json:"name"`
	Host  string `json:"host"`
	Start string `json:"start"` // RFC 3339, with the offset
	End   string `json:"end"`
	// Prequeue: how long before Start the room opens and those who come
	// wait for it ("30m"; "" none).
	Prequeue string `json:"prequeue,omitempty"`
	Shuffle  bool   `json:"shuffle,omitempty"`
	// The event's own numbers: 0 ("") the host's; new_per_minute -1 no bound.
	Active       int    `json:"active,omitempty"`
	NewPerMinute int    `json:"new_per_minute,omitempty"`
	Queue        string `json:"queue,omitempty"`
	// Room: one of waiting_room.rooms, of the same host; "" the host's own.
	Room string `json:"room,omitempty"`
	// As listed: when the room opens, and where the event stands now:
	// to_come, prequeue, on or over.
	Opens string `json:"opens,omitempty"`
	State string `json:"state,omitempty"`
}

// Where an event stands (RoomEvent.State).
const (
	EventToCome   = "to_come"
	EventPrequeue = "prequeue"
	EventOn       = "on"
	EventOver     = "over"
)

// roomEvents are waiting_room.events as listed, by start.
func roomEvents(cfg *config.Config, now time.Time) []RoomEvent {
	out := []RoomEvent{}
	for _, e := range cfg.WaitingRoom.Events {
		p, ev, err := e.Check()
		if err != nil {
			continue // a reload refuses it: not in the config that runs
		}
		r := RoomEvent{Name: ev.Name, Host: p, Start: ev.Start.Format(time.RFC3339), End: ev.End.Format(time.RFC3339),
			Shuffle: ev.Shuffle, Active: ev.Active, NewPerMinute: ev.NewPerMin, Queue: ev.Queue, Room: e.Room, Opens: ev.Opens().Format(time.RFC3339)}
		if ev.Prequeue > 0 {
			r.Prequeue = shortDuration(ev.Prequeue)
		}
		switch {
		case now.Before(ev.Opens()):
			r.State = EventToCome
		case now.Before(ev.Start):
			r.State = EventPrequeue
		case now.Before(ev.End):
			r.State = EventOn
		default:
			r.State = EventOver
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b RoomEvent) int { return strings.Compare(a.Start, b.Start) })
	return out
}

// doc is the event as tempeh.yaml writes it: what it sets, nothing more.
func (e RoomEvent) doc(prequeue time.Duration) map[string]any {
	m := map[string]any{"name": e.Name, "host": e.Host, "start": e.Start, "end": e.End}
	if prequeue > 0 {
		m["prequeue"] = shortDuration(prequeue)
	}
	if e.Shuffle {
		m["shuffle"] = true
	}
	if e.Active != 0 {
		m["active"] = e.Active
	}
	if e.NewPerMinute != 0 {
		m["new_per_minute"] = e.NewPerMinute
	}
	if e.Queue != "" {
		m["queue"] = e.Queue
	}
	if e.Room != "" {
		m["room"] = e.Room
	}
	return m
}

// setRoomEvent writes an event into waiting_room.events, or changes the
// one of that name, and reloads: every worker with cluster.redis.
func (a *API) setRoomEvent(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	var req RoomEvent
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.Name = r.PathValue("name")
	var prequeue time.Duration
	if req.Prequeue != "" {
		d, err := time.ParseDuration(req.Prequeue)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "prequeue: a duration from 0 to 12h, such as 30m")
			return
		}
		prequeue = d
	}
	ce := config.RoomEvent{Name: req.Name, Host: strings.TrimSpace(req.Host), Start: req.Start, End: req.End, Prequeue: prequeue,
		Shuffle: req.Shuffle, Active: req.Active, NewPerMinute: req.NewPerMinute, Queue: req.Queue, Room: req.Room}
	p, ev, err := ce.Check()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !ev.End.After(time.Now()) {
		writeErr(w, http.StatusBadRequest, "end: in the past")
		return
	}
	// The times as given, offset and all; the host as the file would have it.
	req.Host = p
	cfg := a.Config()
	all := slices.DeleteFunc(slices.Clone(cfg.WaitingRoom.Events), func(e config.RoomEvent) bool { return e.Name == req.Name })
	had := len(all) < len(cfg.WaitingRoom.Events)
	if err := config.CheckRoomEvents(append(all, ce), cfg.WaitingRoom.Rooms); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	note(r, "name", req.Name, "host", p, "start", req.Start, "end", req.End, "prequeue", shortDuration(prequeue), "shuffle", req.Shuffle,
		"active", req.Active, "new_per_minute", req.NewPerMinute, "queue", req.Queue, "room", req.Room, "changed", had)
	// By name, whatever the file holds: one there and not yet running is
	// replaced too, never kept beside the new.
	ops := []ConfigOp{{Remove: []string{"waiting_room", "events"}, Named: req.Name},
		{Append: []string{"waiting_room", "events"}, Item: req.doc(prequeue), Named: req.Name}}
	if !a.roomWritable(w) || !a.inFile(w, r, ops...) {
		return
	}
	a.roomsReport(w, r)
}

// removeRoomEvent takes an event out of waiting_room.events. Open now, its
// room closes, unless something else holds it open.
func (a *API) removeRoomEvent(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	name := r.PathValue("name")
	note(r, "name", name)
	evs := a.Config().WaitingRoom.Events
	if !slices.ContainsFunc(evs, func(e config.RoomEvent) bool { return e.Name == name }) {
		writeErr(w, http.StatusNotFound, "waiting_room.events has none named "+name)
		return
	}
	// By name only: the file may hold more than this worker runs.
	op := ConfigOp{Remove: []string{"waiting_room", "events"}, Named: name}
	if !a.roomWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.roomsReport(w, r)
}
