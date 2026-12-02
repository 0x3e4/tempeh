package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// RoomSettings is the body of PUT /v1/rooms/settings: how many visitors a
// host takes at once while its waiting room is open. Without Host (or
// "all"), for every host without its own (waiting_room.active, and Idle,
// waiting_room.idle); with one, a name or *.domain, its own
// (waiting_room.hosts).
type RoomSettings struct {
	Host   string `json:"host,omitempty"`
	Active int    `json:"active"`
	Idle   string `json:"idle,omitempty"` // "5m"; for every host only
}

// RoomHost is an entry of waiting_room.hosts.
type RoomHost struct {
	Host   string `json:"host"`
	Active int    `json:"active"`
}

// RoomHostDoc is a waiting_room.hosts entry as tempeh.yaml writes it.
type RoomHostDoc struct {
	Active int `yaml:"active" json:"active"`
}

// roomHosts are waiting_room.hosts, normalized and sorted.
func roomHosts(cfg *config.Config) []RoomHost {
	out := []RoomHost{}
	for h, o := range cfg.WaitingRoom.Hosts {
		if n, ok := config.HostPattern(h); ok {
			out = append(out, RoomHost{Host: n, Active: o.Active})
		}
	}
	slices.SortFunc(out, func(a, b RoomHost) int { return strings.Compare(a.Host, b.Host) })
	return out
}

// roomWritable answers the request and reports false when tempeh.yaml is
// not written here.
func (a *API) roomWritable(w http.ResponseWriter) bool {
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
	var req RoomSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Active < 1 || req.Active > 10_000_000 {
		writeErr(w, http.StatusBadRequest, "active: from 1 to 10000000 visitors at once")
		return
	}
	cfg := a.Config()
	host := strings.TrimSpace(req.Host)
	var ops []ConfigOp
	if host == "" || host == "*" || strings.EqualFold(host, "all") { // as the bypass takes every host
		note(r, "active", req.Active, "before", cfg.WaitingRoom.Active)
		if req.Active != cfg.WaitingRoom.Active {
			ops = append(ops, ConfigOp{Set: []string{"waiting_room", "active"}, Value: req.Active})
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
		before := "none of its own"
		for _, h := range roomHosts(cfg) {
			if h.Host == p {
				before = fmt.Sprint(h.Active)
			}
		}
		note(r, "host", p, "active", req.Active, "before", before)
		if before != fmt.Sprint(req.Active) {
			ops = append(ops, ConfigOp{Set: []string{"waiting_room", "hosts", p}, KeyHost: true, Shape: ShapeRoomHost,
				Value: RoomHostDoc{Active: req.Active}})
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
