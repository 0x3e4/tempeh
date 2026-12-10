package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
)

// RoomPath is a room of waiting_room.rooms, as GET /v1/rooms lists it and
// PUT /v1/rooms/paths/{name} takes it: some paths of a host with a queue
// of their own.
type RoomPath struct {
	Name   string   `json:"name"`
	Host   string   `json:"host"`
	Paths  []string `json:"paths"`
	Always bool     `json:"always,omitempty"`
	// The room's own numbers: 0 ("", null) waiting_room's; new_per_minute
	// -1 no bound.
	Active       int    `json:"active,omitempty"`
	NewPerMinute int    `json:"new_per_minute,omitempty"`
	Queue        string `json:"queue,omitempty"`
	JSON         *bool  `json:"json,omitempty"`
	// Events: those of waiting_room.events that name it, as listed.
	Events []string `json:"events,omitempty"`
}

// roomPaths are waiting_room.rooms as tempeh.yaml lists them: the first
// of a host's that holds a path takes it.
func roomPaths(cfg *config.Config) []RoomPath {
	out := []RoomPath{}
	for _, r := range cfg.WaitingRoom.Rooms {
		p, ok := config.HostPattern(r.Host)
		if !ok {
			continue // a reload refuses it: not in the config that runs
		}
		rp := RoomPath{Name: r.Name, Host: p, Paths: slices.Clone(r.Paths), Always: r.Always, Active: r.Active,
			NewPerMinute: r.NewPerMinute, Queue: r.Queue, JSON: r.JSON}
		for _, e := range cfg.WaitingRoom.Events {
			if e.Room == r.Name {
				rp.Events = append(rp.Events, e.Name)
			}
		}
		out = append(out, rp)
	}
	return out
}

// doc is the room as tempeh.yaml writes it: what it sets, nothing more.
func (r RoomPath) doc() map[string]any {
	m := map[string]any{"name": r.Name, "host": r.Host, "paths": r.Paths}
	if r.Always {
		m["always"] = true
	}
	if r.Active != 0 {
		m["active"] = r.Active
	}
	if r.NewPerMinute != 0 {
		m["new_per_minute"] = r.NewPerMinute
	}
	if r.Queue != "" {
		m["queue"] = r.Queue
	}
	if r.JSON != nil {
		m["json"] = *r.JSON
	}
	return m
}

var roomPathsAt = []string{"waiting_room", "rooms"}

// setRoomPath writes a room into waiting_room.rooms, or changes the one of
// that name where it stands (the order says which room takes a path), and
// reloads: every worker with cluster.redis.
func (a *API) setRoomPath(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	var req RoomPath
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.Name, req.Events = r.PathValue("name"), nil
	req.Host = strings.TrimSpace(req.Host)
	paths := make([]string, 0, len(req.Paths))
	for _, p := range req.Paths {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	req.Paths = paths
	cr := config.RoomPaths{Name: req.Name, Host: req.Host, Paths: req.Paths, Always: req.Always, Active: req.Active,
		NewPerMinute: req.NewPerMinute, Queue: req.Queue, JSON: req.JSON}
	if err := config.CheckRoomsChange(nil, []config.RoomPaths{cr}, nil); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p, _ := config.HostPattern(req.Host)
	req.Host, cr.Host = p, p // as the file would have it
	cfg := a.Config()
	rooms := slices.Clone(cfg.WaitingRoom.Rooms)
	i := slices.IndexFunc(rooms, func(x config.RoomPaths) bool { return x.Name == req.Name })
	if i >= 0 {
		rooms[i] = cr
	} else {
		rooms = append(rooms, cr)
	}
	if err := config.CheckRoomsChange(cfg, rooms, cfg.WaitingRoom.Except); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	note(r, "name", req.Name, "host", p, "paths", strings.Join(req.Paths, " "), "always", req.Always, "active", req.Active,
		"new_per_minute", req.NewPerMinute, "queue", req.Queue, "changed", i >= 0)
	op := ConfigOp{Append: roomPathsAt, Item: req.doc(), Named: req.Name}
	if i >= 0 {
		op = ConfigOp{Replace: roomPathsAt, Item: req.doc(), Named: req.Name}
	}
	if !a.roomWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.roomsReport(w, r)
}

// removeRoomPath takes a room out of waiting_room.rooms: its paths wait
// in the host's room again. Refused while an event names it.
func (a *API) removeRoomPath(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	name := r.PathValue("name")
	note(r, "name", name)
	cfg := a.Config()
	if !slices.ContainsFunc(cfg.WaitingRoom.Rooms, func(x config.RoomPaths) bool { return x.Name == name }) {
		writeErr(w, http.StatusNotFound, "waiting_room.rooms has none named "+name)
		return
	}
	if i := slices.IndexFunc(cfg.WaitingRoom.Events, func(e config.RoomEvent) bool { return e.Room == name }); i >= 0 {
		writeErr(w, http.StatusConflict, "the event "+cfg.WaitingRoom.Events[i].Name+" names "+name+": take it out or change it first")
		return
	}
	op := ConfigOp{Remove: roomPathsAt, Named: name}
	if !a.roomWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.roomsReport(w, r)
}

// RoomExcept is the body of PUT /v1/rooms/except: the paths that wait in
// no room, every host's.
type RoomExcept struct {
	Paths []string `json:"paths"`
}

// setRoomExcept writes waiting_room.except, the whole list.
func (a *API) setRoomExcept(w http.ResponseWriter, r *http.Request) {
	if a.roomsOff(w) { // first: nothing of waiting_room told while it is off
		return
	}
	var req RoomExcept
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	paths := []string{}
	for _, p := range req.Paths {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	cfg := a.Config()
	if err := config.CheckRoomsChange(cfg, cfg.WaitingRoom.Rooms, paths); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note(r, "paths", strings.Join(paths, " "))
	op := ConfigOp{Set: []string{"waiting_room", "except"}, Value: paths}
	if !a.roomWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.roomsReport(w, r)
}
