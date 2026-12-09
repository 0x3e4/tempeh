package api

import (
	"context"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/room"
)

// GET /v1/rooms: the rooms visited while open, and how each host's
// upstream copes, with what waiting_room.auto would say of it.
func TestRooms(t *testing.T) {
	e := setup(t)
	var rep RoomsReport
	if code := e.call("GET", "/v1/rooms", "reader", nil, &rep); code != 200 || rep.Rooms == nil || rep.Load == nil || rep.AutoOn {
		t.Fatalf("empty: %d %+v", code, rep)
	}
	e.a.Edge.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute} })
	e.a.Edge.Load = room.NewLoad()
	now := time.Now()
	e.a.Edge.Room.Visit(context.Background(), "shop.example.com", nil, "a", true, now)
	e.a.Edge.Room.Visit(context.Background(), "shop.example.com", nil, "b", true, now)
	e.a.Edge.Load.Begin("shop.example.com", now).Done(120*time.Millisecond, false, now)
	if code := e.call("GET", "/v1/rooms", "reader", nil, &rep); code != 200 || len(rep.Rooms) != 1 || len(rep.Load) != 1 {
		t.Fatalf("%d %+v", code, rep)
	}
	r, l := rep.Rooms[0], rep.Load[0]
	if r.Host != "shop.example.com" || r.Active != 1 || r.Waiting != 1 || r.Capacity != 1 {
		t.Errorf("room %+v", r)
	}
	if l.Host != "shop.example.com" || l.Answers != 1 || l.MedianMS != 200 || l.Over != "" {
		t.Errorf("load %+v", l)
	}
	// The dashboard reads the thresholds by these names.
	var raw struct {
		Auto map[string]any `json:"auto"`
	}
	e.call("GET", "/v1/rooms", "reader", nil, &raw)
	for _, k := range []string{"in_flight", "latency", "errors", "for"} {
		if _, ok := raw.Auto[k]; !ok {
			t.Errorf("auto has no %q: %v", k, raw.Auto)
		}
	}
}
