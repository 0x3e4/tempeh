package api

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/0x3e4/tempeh/internal/room"
)

// RoomsReport is GET /v1/rooms: the waiting rooms of the hosts visited
// while one was open, as this worker last read their queues (with Redis,
// every worker's), and how each host's upstream copes, as this worker
// measured it (what waiting_room.auto judges by).
type RoomsReport struct {
	Rooms []room.Status `json:"rooms"`
	Load  []HostLoad    `json:"load"`
	// Auto is waiting_room.auto's thresholds (0: left out), and whether
	// any is set.
	Auto         room.Auto `json:"auto"`
	AutoOn       bool      `json:"auto_on"`
	Active       int       `json:"active"`                   // waiting_room.active, for hosts without their own
	NewPerMinute int       `json:"new_per_minute,omitempty"` // waiting_room.new_per_minute; 0 no bound
	Queue        string    `json:"queue,omitempty"`          // waiting_room.queue; "" fifo
	JSON         bool      `json:"json,omitempty"`           // waiting_room.json
	// Hosts are waiting_room.hosts: the hosts (and *.domain) with a number
	// of their own.
	Hosts []RoomHost `json:"hosts"`
	// Events are waiting_room.events, by start.
	Events []RoomEvent `json:"events"`
	// Paths are waiting_room.rooms, as listed; Except waiting_room.except.
	Paths    []RoomPath `json:"paths"`
	Except   []string   `json:"except"`
	Idle     string     `json:"idle"`
	Measured string     `json:"measured"` // the window of the medians and errors
}

// HostLoad is a host's upstream as room.Load measured it.
type HostLoad struct {
	Host      string  `json:"host"`
	InFlight  int64   `json:"in_flight"`
	Answers   int     `json:"answers"`
	Failed    int     `json:"failed"`
	MedianMS  int64   `json:"median_ms"` // the upper edge of its histogram bin; 0 without answers
	Over      string  `json:"over,omitempty"`
	FailedPct float64 `json:"failed_pct"`
}

func (a *API) roomsReport(w http.ResponseWriter, _ *http.Request) {
	if a.roomsOff(w) {
		return
	}
	cfg, now := a.Config(), time.Now()
	rep := RoomsReport{Rooms: []room.Status{}, Load: []HostLoad{}, Auto: cfg.WaitingRoom.Auto.Auto,
		Active: cfg.WaitingRoom.Active, Idle: cfg.WaitingRoom.Idle.String(), Measured: "30s", Hosts: roomHosts(cfg), Events: roomEvents(cfg, now), Paths: roomPaths(cfg), Except: append([]string{}, cfg.WaitingRoom.Except...), NewPerMinute: cfg.WaitingRoom.NewPerMinute, Queue: cfg.WaitingRoom.Queue, JSON: cfg.WaitingRoom.JSON}
	rep.AutoOn = rep.Auto.On()
	if a.Edge != nil && a.Edge.Room != nil {
		if st := a.Edge.Room.Statuses(now); st != nil {
			rep.Rooms = st
		}
		slices.SortFunc(rep.Rooms, func(x, y room.Status) int {
			if x.Waiting != y.Waiting {
				return cmp.Compare(y.Waiting, x.Waiting)
			}
			return cmp.Or(cmp.Compare(x.Host, y.Host), cmp.Compare(x.Room, y.Room))
		})
	}
	if a.Edge != nil && a.Edge.Load != nil {
		loads := a.Edge.Load.Measures(now)
		for _, h := range slices.Sorted(maps.Keys(loads)) {
			m := loads[h]
			hl := HostLoad{Host: h, InFlight: m.InFlight, Answers: m.Answers, Failed: m.Failed, MedianMS: m.Median.Milliseconds()}
			if m.Answers > 0 {
				hl.FailedPct = float64(m.Failed*1000/m.Answers) / 10
			}
			if auto, on := cfg.RoomAuto(h); on {
				hl.Over = auto.Over(m)
			}
			rep.Load = append(rep.Load, hl)
		}
	}
	writeJSON(w, http.StatusOK, rep)
}
