package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// A proposal of a waiting-room event (waiting_room.events) adds a new one,
// for one host, by its name (the target); its value is the event as PUT
// /api/rooms/events/{name} takes it, in JSON. It never changes or takes
// out an event there is, never lifts the room's bound on how many come in
// (new_per_minute -1), and never lets more in at once or per minute than
// the room does without it.

var roomEventMu sync.Mutex

// roomEventNow: ruleNew while no event of waiting_room.events has the name.
func roomEventNow(a *API, _ ruleIndex, name string) (string, bool) {
	if !config.RoomEventName(name) {
		return "", false
	}
	if slices.ContainsFunc(a.Config().WaitingRoom.Events, func(e config.RoomEvent) bool { return e.Name == name }) {
		return "exists", true
	}
	return ruleNew, true
}

// proposedRoomEvent checks an event proposed as name, in the JSON v: as
// tempeh writes it, as setRoomEvent takes it, for one host, within the
// room's numbers, and beside the host's other events.
func (a *API) proposedRoomEvent(name, v string) (RoomEvent, error) {
	var e RoomEvent
	dec := json.NewDecoder(strings.NewReader(v))
	dec.DisallowUnknownFields()
	if len(v) > 2<<10 || dec.Decode(&e) != nil || dec.More() {
		return e, errors.New("not an event as tempeh writes it")
	}
	if canon, _ := json.Marshal(e); string(canon) != v || e.Opens != "" || e.State != "" {
		return e, errors.New("not an event as tempeh writes it")
	}
	if e.Name != name {
		return e, errors.New("the event's name is not the one proposed")
	}
	var prequeue time.Duration
	if e.Prequeue != "" {
		d, err := time.ParseDuration(e.Prequeue)
		if err != nil || e.Prequeue != shortDuration(d) {
			return e, errors.New("prequeue: a duration from 0 to 12h, such as 30m")
		}
		prequeue = d
	}
	ce := config.RoomEvent{Name: e.Name, Host: e.Host, Start: e.Start, End: e.End, Prequeue: prequeue,
		Shuffle: e.Shuffle, Active: e.Active, NewPerMinute: e.NewPerMinute, Queue: e.Queue, Room: e.Room}
	host, ev, err := ce.Check()
	switch {
	case err != nil:
		return e, err
	case host != e.Host:
		return e, errors.New("host: as tempeh writes it, " + host)
	case strings.HasPrefix(host, "*."):
		return e, errors.New("host: one host name or address; a *.domain is set on the dashboard")
	case !ev.End.After(time.Now()):
		return e, errors.New("end: in the past")
	case e.NewPerMinute < 0:
		return e, errors.New("new_per_minute: a proposal never lifts the room's bound")
	}
	cfg := a.Config()
	own := cfg.RoomFor(config.RoomKeyOf(host, e.Room))
	if e.Active > 0 && own.Active > 0 && e.Active > own.Active {
		return e, fmt.Errorf("active: at most the room's %d", own.Active)
	}
	if e.NewPerMinute > 0 && own.NewPerMin > 0 && e.NewPerMinute > own.NewPerMin {
		return e, fmt.Errorf("new_per_minute: at most the room's %d", own.NewPerMin)
	}
	others := slices.DeleteFunc(slices.Clone(cfg.WaitingRoom.Events), func(x config.RoomEvent) bool { return x.Name == name })
	if err := config.CheckRoomEvents(append(others, ce), cfg.WaitingRoom.Rooms); err != nil {
		return e, err
	}
	// Nor at the time of one of a *.domain over the host: the host's own
	// would hold the room in its place, with its own numbers, pre-queue
	// and draw (tempeh.yaml takes the two; a proposal does not).
	for _, x := range others {
		xp, xev, err := x.Check()
		if err == nil && x.Room == e.Room && xp != host && config.HostMatches([]string{xp}, host) &&
			ev.Opens().Before(xev.End) && xev.Opens().Before(ev.End) {
			return e, fmt.Errorf("%s of %s holds the room then: an event of one host goes in its place", x.Name, xp)
		}
	}
	return e, nil
}

// addRoomEvent writes a proposed event into waiting_room.events: only
// added, never in place of one of that name the file holds (loaded here
// or not yet), and reloads. Passed on to the other workers only when it
// was added here: else the person is told it was not, and it is nowhere.
func (a *API) addRoomEvent(w http.ResponseWriter, r *http.Request, e RoomEvent) {
	var prequeue time.Duration
	if e.Prequeue != "" {
		prequeue, _ = time.ParseDuration(e.Prequeue) // checked before
	}
	note(r, "name", e.Name, "host", e.Host, "start", e.Start, "end", e.End, "prequeue", shortDuration(prequeue), "shuffle", e.Shuffle,
		"active", e.Active, "new_per_minute", e.NewPerMinute, "queue", e.Queue, "room", e.Room)
	if !a.roomWritable(w) {
		return
	}
	res, code, err := a.writeOpsShared(r, false, ConfigOp{Append: []string{"waiting_room", "events"}, Item: e.doc(prequeue), Named: e.Name})
	switch {
	case err != nil:
		writeErr(w, code, err.Error())
		return
	case !res.Changed:
		writeErr(w, http.StatusConflict, "tempeh.yaml has an event named "+e.Name+" already")
		return
	}
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "written to tempeh.yaml, but the reload failed: "+redactSecrets(err.Error()))
		return
	}
	a.roomsReport(w, r)
}

// proposeRoomEventTool proposes a new waiting-room event.
func proposeRoomEventTool(a *API, c *toolCall) (any, error) {
	host, ok := config.HostPattern(c.str("host"))
	if !ok {
		return nil, errors.New("host: a host name or an address")
	}
	e := RoomEvent{Name: c.str("name"), Host: host, Start: c.str("start"), End: c.str("end"),
		Active: c.num("active", 0), NewPerMinute: c.num("new_per_minute", 0), Queue: c.str("queue"), Room: c.str("room")}
	if m := c.num("prequeue_minutes", 0); m > 0 {
		e.Prequeue = shortDuration(time.Duration(m) * time.Minute)
	}
	e.Shuffle, _ = c.args["shuffle"].(bool)
	// The times as tempeh writes them back, so that what is confirmed reads
	// as what is listed.
	for _, t := range []*string{&e.Start, &e.End} {
		if at, err := time.Parse(time.RFC3339, *t); err == nil {
			*t = at.Format(time.RFC3339)
		}
	}
	v, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return a.asGrant(c, http.MethodPost, "/api/mcp/proposals", ProposalRequest{Kind: "room_event", Target: e.Name, Value: string(v), Reason: c.str("reason")})
}

// roomEventTitle is a proposed event in a line, for the notification.
func roomEventTitle(name, v string) string {
	var e RoomEvent
	_ = json.Unmarshal([]byte(v), &e)
	pre := ""
	if e.Prequeue != "" {
		pre = ", nobody new in for " + e.Prequeue + " before"
	}
	return fmt.Sprintf("waiting-room event %s for %s, %s to %s%s", name, e.Host, e.Start, e.End, pre)
}
