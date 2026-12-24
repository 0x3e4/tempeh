package edge

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/nel"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// The waiting room's pass, in its cookie: flags (1: inside, ticket),
// the number of the place or the ticket (8), expiry (8), binding (16), MAC.
// It is bound to the network and the host only: a browser that moves to
// HTTP/3 changes its TLS fingerprint, and would lose its place.
const (
	roomPassSize  = 1 + 8 + 8 + 16
	roomPassTTL   = 24 * time.Hour
	roomPassIn    = 1
	roomPassTkt   = 2
	roomRetryMin  = 30 // seconds a client that is no browser is told to come back after, at least
	roomRetryMost = 600
)

// roomBinding ties a pass to the client's network (/24, /64; a Tor
// circuit by itself) and the room: the host's (its name), or one of its
// own (host/name), so a pass of one room is none in another.
func roomBinding(req *engine.Request, key string) []byte {
	h := sha256.New()
	if a, err := netip.ParseAddr(req.ClientIP); err == nil {
		a = a.Unmap()
		bits := 64
		if a.Is4() {
			bits = 24
		}
		h.Write([]byte(onion.Prefix(a, bits).String()))
	}
	h.Write([]byte{0})
	h.Write([]byte(key))
	return h.Sum(nil)[:16]
}

// pickRoom finds the room a request is in (waiting_room.rooms, or its
// host's), and whether it waits there: in the host's room while that is
// open, in one of the host's own while the host's is, while an event of
// that room holds it, or always with always: true; in none on a path of
// waiting_room.except. may: no bypass a person set goes over it.
func (s *Server) pickRoom(r *http.Request, rc *reqCtx, may bool) {
	host := stats.Host(rc.req.Host)
	key, always, except := host, false, false
	if f := s.limits.Load().roomKey; f != nil {
		key, always, except = f(host, r.URL.Path, r.URL.RawPath != "")
	}
	rc.roomKey = key
	switch {
	case except || s.Room == nil || !s.roomsOn():
		rc.inRoom = false
	case key == host:
		rc.inRoom = rc.wait
	default:
		rc.inRoom = rc.wait || may && (always || s.Room.Scheduled(key, time.Now()))
	}
}

// roomCookie is the cookie of a room's pass: waiting_room.cookie for a
// host's room, with _name for one of its own.
func (s *Server) roomCookie(key string) string {
	name := s.limits.Load().roomCookie
	if name == "" { // a hand-made config
		name = "tempeh_room"
	}
	if _, room := room.SplitKey(key); room != "" {
		name += "_" + room
	}
	return name
}

// roomPass is the pass the request carries, nil for none that holds.
func (s *Server) roomPass(r *http.Request, req *engine.Request, name, key string) (*room.Pass, time.Time) {
	c, err := r.Cookie(name)
	if err != nil {
		return nil, time.Time{}
	}
	data, ok := s.open("room", c.Value, roomPassSize)
	if !ok {
		return nil, time.Time{}
	}
	expires := int64(binary.BigEndian.Uint64(data[9:]))
	if time.Now().Unix() > expires || !hmac.Equal(data[17:], roomBinding(req, key)) {
		return nil, time.Time{}
	}
	n := int64(binary.BigEndian.Uint64(data[1:]))
	if n <= 0 {
		return nil, time.Time{}
	}
	// Given when it expires less its life: a ticket's cookie is set once,
	// when the ticket is, so this is when it began to wait.
	given := time.Unix(expires, 0).Add(-roomPassTTL)
	return &room.Pass{Inside: data[0]&roomPassIn != 0, Ticket: data[0]&roomPassTkt != 0, N: n}, given
}

// setRoomPass gives the visitor its pass.
func (s *Server) setRoomPass(w http.ResponseWriter, r *http.Request, rc *reqCtx, p room.Pass, name, key string) {
	data := make([]byte, roomPassSize)
	if p.Inside {
		data[0] |= roomPassIn
	}
	if p.Ticket {
		data[0] |= roomPassTkt
	}
	binary.BigEndian.PutUint64(data[1:], uint64(p.N))
	binary.BigEndian.PutUint64(data[9:], uint64(time.Now().Add(roomPassTTL).Unix()))
	copy(data[17:], roomBinding(rc.req, key))
	http.SetCookie(w, &http.Cookie{Name: name, Value: s.seal("room", data), Path: "/", HttpOnly: true,
		Secure: s.https(r, rc), SameSite: http.SameSiteLaxMode, MaxAge: int(roomPassTTL / time.Second)})
}

// waitingRoom takes a request the rules let through past the host's
// waiting room, while one is open for it (tempeh ctl wait): through, or
// waiting its turn (rc.room, answered by answerRoom).
func (s *Server) waitingRoom(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	d := &rc.decision
	if !rc.inRoom || s.Room == nil || d.Action != engine.ActionAllow || r.URL.Path == ChallengePath || r.URL.Path == nel.Path {
		return
	}
	req := rc.req
	key := rc.roomKey
	name := s.roomCookie(key)
	pass, given := s.roomPass(r, req, name, key)
	// A client that asks for JSON, on a room that answers it, waits as a
	// browser does: an app or a page's own script shows where it stands.
	opts := s.Room.For(key, time.Now())
	rc.roomJSON = !showsDocument(r) && acceptsJSON(r.Header.Get("Accept")) && opts.JSON
	// While there is room it comes through as any client that shows no
	// page, holding no place; only one that would be turned away waits.
	v := s.Room.Visit(r.Context(), key, pass, s.loginKey(req.ClientIP), showsDocument(r), time.Now())
	if rc.roomJSON && !v.In && v.Ticket == 0 && !v.Rejected {
		v = s.Room.Visit(r.Context(), key, pass, s.loginKey(req.ClientIP), true, time.Now())
	}
	if v.Pass != nil {
		s.setRoomPass(w, r, rc, *v.Pass, name, key)
	}
	switch {
	case v.In && v.Admitted && v.Pass != nil && v.Pass.Inside:
		// Let in now, once a place: counted as let in, and the wait of a
		// ticket whose turn came.
		req.Room = engine.RoomInfo{State: engine.RoomLetIn}
		if v.Pass.Ticket {
			req.Room.Ticket = v.Pass.N
			if pass != nil && pass.Ticket && pass.N == v.Pass.N && !given.IsZero() {
				req.Room.Waited = int64(max(time.Since(given), 0) / time.Second) // how long it waited its turn
			}
		}
	case v.In && (v.Pass != nil && v.Pass.Inside || pass != nil && pass.Inside):
		// Its place already: one inside, the place its address holds, or a
		// ticket let in before whose old cookie came again.
		req.Room = engine.RoomInfo{State: engine.RoomInside}
	case v.In:
		req.Room = engine.RoomInfo{State: engine.RoomPassed}
	case v.Ticket > 0 && !v.Starts.IsZero():
		req.Room = engine.RoomInfo{State: engine.RoomPrequeue, Ticket: v.Ticket, Ahead: v.Ahead}
	case v.Lot:
		req.Room = engine.RoomInfo{State: engine.RoomDrawing, Ticket: v.Ticket}
	case v.Ticket > 0:
		req.Room = engine.RoomInfo{State: engine.RoomWaiting, Ticket: v.Ticket, Ahead: v.Ahead}
	case v.Rejected:
		req.Room = engine.RoomInfo{State: engine.RoomRejected}
	default:
		req.Room = engine.RoomInfo{State: engine.RoomFull}
	}
	if e, ok := opts.Event(); ok {
		req.Room.Event = e.Name
	}
	_, req.Room.Room = room.SplitKey(key)
	if v.In {
		return
	}
	rc.room = &v
	d.Action = engine.ActionChallenge
	switch {
	case !v.Starts.IsZero() && v.Ticket > 0:
		d.Reason = fmt.Sprintf("waiting room: ticket %d, waiting for the event %s to start at %s", v.Ticket, req.Room.Event, v.Starts.UTC().Format(time.RFC3339))
	case !v.Starts.IsZero():
		d.Reason = fmt.Sprintf("waiting room: nobody comes in before the event %s starts at %s", req.Room.Event, v.Starts.UTC().Format(time.RFC3339))
	case v.Lot:
		d.Reason = fmt.Sprintf("waiting room: ticket %d, by lot among %d", v.Ticket, v.Waiting)
	case v.Ticket > 0:
		d.Reason = fmt.Sprintf("waiting room: ticket %d, %d ahead", v.Ticket, v.Ahead)
	case v.Rejected:
		d.Reason = "waiting room: full, and no queue (queue: reject)"
	default:
		d.Reason = "waiting room: full, and no page to wait on"
	}
	d.Matches = append(d.Matches, engine.Match{Rule: engine.RuleWaitingRoom, Title: "The waiting room is open, and the host is full",
		Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionChallenge})
}

// answerRoom answers a request that waits: the waiting page for a browser,
// 503 with Retry-After for anything else.
func (s *Server) answerRoom(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	v, req := rc.room, rc.req
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-transform")
	h.Set("X-Tempeh-Request-Id", req.ID)
	retry := int(v.Wait / time.Second)
	retry = min(max(retry, roomRetryMin), roomRetryMost)
	if v.Ticket > 0 {
		// A ticket keeps its turn by asking as often as the waiting page does:
		// told to wait longer, it would miss it.
		retry = int(room.Poll / time.Second)
	}
	h.Set("Retry-After", strconv.Itoa(retry))
	if rc.roomJSON {
		s.answerRoomJSON(w, v, req, retry)
		return
	}
	full := v.Rejected && showsDocument(r) // no queue: a page that says to come back
	if !full && (v.Ticket == 0 || !showsDocument(r)) {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "Too many visitors right now: try again in %d seconds.\nReference: %s\n", retry, req.ID)
		return
	}
	nonce := page.Nonce()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", page.CSP(nonce, false, false))
	h.Set("Referrer-Policy", "no-referrer")
	s.pageHeaders(h, req)
	if full {
		// Not let in, and no turn to wait for: 503, so nothing takes the
		// page for the site's.
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		// 200: the page is the answer for now, and asks again by itself; a
		// browser shows it either way, a crawler that got here is told 503.
		w.WriteHeader(http.StatusOK)
	}
	if r.Method == http.MethodHead {
		return
	}
	minutes, opens := 0, 0
	if v.Wait > 0 && !full {
		minutes = max(1, int((v.Wait+time.Minute-1)/time.Minute))
	}
	if !v.Starts.IsZero() {
		minutes = 0
		if until := time.Until(v.Starts); until > 0 { // past: being drawn, no time to tell
			opens = max(1, int((until+time.Minute-1)/time.Minute))
		}
	}
	lim := s.limits.Load()
	_ = s.theme(lim, r.Host).In(r.Header.Get("Accept-Language")).Render(w, page.Page{Nonce: nonce, Reference: req.ID,
		Room: &page.Room{Ahead: v.Ahead, Minutes: minutes, Every: int(room.Poll / time.Second),
			Lot: v.Lot, Waiting: max(v.Waiting-1, 0), Full: full, Opens: opens, Shuffle: v.Shuffle && !v.Lot}})
}

// roomsOn reports whether the waiting room may run (features.waiting_room):
// off, no request waits, by hand, by load, by event or by path.
func (s *Server) roomsOn() bool {
	l := s.limits.Load()
	return l == nil || !l.roomsOff
}

// TickRooms moves the rooms' queues on, once a second: none while
// features.waiting_room is off.
func (s *Server) TickRooms(ctx context.Context, now time.Time) {
	if s.Room != nil && s.roomsOn() {
		s.Room.Tick(ctx, now)
	}
}

// AutoBy is who opened a waiting room tempeh opened by itself.
const AutoBy = "tempeh"

// autoRoomReason begins the reason of a waiting room tempeh opened by itself.
const autoRoomReason = "upstream overloaded: "

// WatchLoad opens a host's waiting room when its upstream is overloaded
// (waiting_room.auto), and keeps it open while it is and for For after:
// the queue eases the load, and the room does not close and open again
// with every breath. A bypass, an attack mode or a waiting room a person
// set for the host, or for all hosts, stays theirs and is not touched.
func (s *Server) WatchLoad(ctx context.Context, now time.Time) {
	lim := s.limits.Load()
	if s.Load == nil || s.Bypass == nil || lim.roomAuto == nil || lim.roomsOff {
		return
	}
	for host, m := range s.Load.Measures(now) {
		a, on := lim.roomAuto(host)
		if !on {
			continue
		}
		why := a.Over(m)
		if why == "" {
			continue
		}
		cur, open := s.Bypass.Active(host)
		switch {
		case open && (cur.By != AutoBy || cur.Host != host || cur.Mode != state.ModeWait || !strings.HasPrefix(cur.Reason, autoRoomReason)):
			continue // someone else's (a person may be named as tempeh is: the mode and the reason say it too)
		case open && cur.Until.Sub(now) > a.For/2:
			continue // open long enough: written again only now and then
		}
		e := state.Bypass{Host: host, Mode: state.ModeWait, Until: now.Add(a.For), Reason: autoRoomReason + why, By: AutoBy, Created: now}
		if open {
			e.Created = cur.Created
		}
		if err := s.Bypass.Set(e); err != nil {
			s.log.Warn("waiting room not opened", "host", host, "err", err)
			continue
		}
		if open {
			continue
		}
		s.log.Warn("waiting room opened: the upstream is overloaded", "host", host, "why", why, "for", a.For)
		if s.Notifier == nil || !s.Notifier.Enabled(notify.Bypass) {
			continue
		}
		// With several workers, the first that opens it tells people.
		if s.cluster != nil {
			cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			first, err := s.cluster.Claim(cctx, "room-auto:"+host+":"+strconv.FormatInt(now.Unix()/60, 10), now.Add(2*time.Minute))
			cancel()
			if err == nil && !first {
				continue
			}
		}
		s.Notifier.Notify(notify.Event{Kind: notify.Bypass, Severity: notify.Warning,
			Title: "waiting room opened by tempeh on " + notify.Untrusted(host, 80),
			Lines: []string{"upstream overloaded: " + why, "it stays open while it is, and " + a.For.String() + " after"}})
	}
}

// RoomJSON is what a client that asked for JSON is told while it waits
// (waiting_room.json): where it stands, and when to ask again. Its ticket
// is in the room's cookie, which it sends back.
type RoomJSON struct {
	WaitingRoom struct {
		// State: waiting (in turn), drawing (by lot), prequeue (waiting for
		// an event to start), rejected (no queue: come back), full (no
		// ticket).
		State   string `json:"state"`
		Ticket  int64  `json:"ticket,omitempty"`
		Ahead   int64  `json:"ahead,omitempty"`   // in turn: tickets before it
		Waiting int64  `json:"waiting,omitempty"` // by lot, or for the shuffle: those who wait with it
		// Before an event starts: StartsAt when, Shuffle whether the order
		// is drawn then (Ahead means nothing yet). The event's name is the
		// operator's, not told: it may be a launch not yet announced.
		StartsAt string `json:"starts_at,omitempty"`
		Shuffle  bool   `json:"shuffle,omitempty"`
		// WaitSeconds estimates how long it waits yet, 0 when not known;
		// RetrySeconds is when to ask again: a ticket that stops asking
		// leaves the queue.
		WaitSeconds  int    `json:"wait_seconds,omitempty"`
		RetrySeconds int    `json:"retry_seconds"`
		Reference    string `json:"reference"`
	} `json:"waiting_room"`
}

// answerRoomJSON tells a client that asked for JSON where it stands, with
// 503 and Retry-After: nothing takes the answer for the site's.
func (s *Server) answerRoomJSON(w http.ResponseWriter, v *room.Verdict, req *engine.Request, retry int) {
	var out RoomJSON
	o := &out.WaitingRoom
	o.Reference, o.RetrySeconds = req.ID, retry
	if !v.Starts.IsZero() {
		o.StartsAt = v.Starts.UTC().Format(time.RFC3339)
	}
	switch {
	case v.Rejected:
		o.State = "rejected"
	case v.Ticket > 0 && !v.Starts.IsZero():
		o.State, o.Ticket, o.Ahead, o.Shuffle = engine.RoomPrequeue, v.Ticket, v.Ahead, v.Shuffle && !v.Lot
		if v.Lot || v.Shuffle {
			o.Ahead, o.Waiting = 0, max(v.Waiting-1, 0)
		}
	case v.Lot:
		o.State, o.Ticket, o.Waiting = engine.RoomDrawing, v.Ticket, max(v.Waiting-1, 0)
	case v.Ticket > 0:
		o.State, o.Ticket, o.Ahead = engine.RoomWaiting, v.Ticket, v.Ahead
	default:
		o.State = engine.RoomFull
	}
	if v.Ticket > 0 {
		// A ticket keeps its place by asking: as the waiting page does.
		o.RetrySeconds = int(room.Poll / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(o.RetrySeconds))
		o.WaitSeconds = int(v.Wait / time.Second)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(out)
}

// acceptsJSON reports whether an Accept header names JSON (application/json
// or a +json type) with a weight above zero; */* alone is not asking for it.
func acceptsJSON(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		mt, params, _ := strings.Cut(part, ";")
		mt = strings.ToLower(strings.TrimSpace(mt))
		if mt != "application/json" && !strings.HasSuffix(mt, "+json") {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(strings.TrimSpace(k), "q") {
				if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
					q = f
				}
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}

// NoteRooms writes down, for the statistics, how many wait in each room
// open lately: the most of each minute is what the dashboard shows.
func (s *Server) NoteRooms(now time.Time) {
	if s.Room == nil || s.Stats == nil || !s.roomsOn() {
		return
	}
	st := s.Room.Statuses(now)
	if len(st) == 0 {
		return
	}
	waiting := make(map[string]int64, len(st))
	for _, r := range st {
		waiting[r.Host] += r.Waiting // a host's rooms of their own with its own
	}
	s.Stats.RoomWaiting(now, waiting)
}
