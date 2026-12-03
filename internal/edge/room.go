package edge

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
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
// circuit by itself) and the host.
func roomBinding(req *engine.Request) []byte {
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
	h.Write([]byte(stats.Host(req.Host)))
	return h.Sum(nil)[:16]
}

// roomPass is the pass the request carries, nil for none that holds.
func (s *Server) roomPass(r *http.Request, req *engine.Request, name string) *room.Pass {
	c, err := r.Cookie(name)
	if err != nil {
		return nil
	}
	data, ok := s.open("room", c.Value, roomPassSize)
	if !ok || time.Now().Unix() > int64(binary.BigEndian.Uint64(data[9:])) || !hmac.Equal(data[17:], roomBinding(req)) {
		return nil
	}
	n := int64(binary.BigEndian.Uint64(data[1:]))
	if n <= 0 {
		return nil
	}
	return &room.Pass{Inside: data[0]&roomPassIn != 0, Ticket: data[0]&roomPassTkt != 0, N: n}
}

// setRoomPass gives the visitor its pass.
func (s *Server) setRoomPass(w http.ResponseWriter, r *http.Request, rc *reqCtx, p room.Pass, name string) {
	data := make([]byte, roomPassSize)
	if p.Inside {
		data[0] |= roomPassIn
	}
	if p.Ticket {
		data[0] |= roomPassTkt
	}
	binary.BigEndian.PutUint64(data[1:], uint64(p.N))
	binary.BigEndian.PutUint64(data[9:], uint64(time.Now().Add(roomPassTTL).Unix()))
	copy(data[17:], roomBinding(rc.req))
	http.SetCookie(w, &http.Cookie{Name: name, Value: s.seal("room", data), Path: "/", HttpOnly: true,
		Secure: s.https(r, rc), SameSite: http.SameSiteLaxMode, MaxAge: int(roomPassTTL / time.Second)})
}

// waitingRoom takes a request the rules let through past the host's
// waiting room, while one is open for it (tempeh ctl wait): through, or
// waiting its turn (rc.room, answered by answerRoom).
func (s *Server) waitingRoom(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	d := &rc.decision
	if !rc.wait || s.Room == nil || d.Action != engine.ActionAllow || r.URL.Path == ChallengePath || r.URL.Path == nel.Path {
		return
	}
	req := rc.req
	name := s.limits.Load().roomCookie
	if name == "" { // a hand-made config
		name = "tempeh_room"
	}
	pass := s.roomPass(r, req, name)
	v := s.Room.Visit(r.Context(), stats.Host(req.Host), pass, s.loginKey(req.ClientIP), showsDocument(r), time.Now())
	if v.Pass != nil {
		s.setRoomPass(w, r, rc, *v.Pass, name)
	}
	switch {
	case v.In && v.Pass != nil && v.Pass.Inside:
		req.Room = engine.RoomInfo{State: engine.RoomLetIn}
		if v.Pass.Ticket {
			req.Room.Ticket = v.Pass.N
		}
	case v.In && pass != nil && pass.Inside:
		req.Room = engine.RoomInfo{State: engine.RoomInside}
	case v.In:
		req.Room = engine.RoomInfo{State: engine.RoomPassed}
	case v.Lot:
		req.Room = engine.RoomInfo{State: engine.RoomDrawing, Ticket: v.Ticket}
	case v.Ticket > 0:
		req.Room = engine.RoomInfo{State: engine.RoomWaiting, Ticket: v.Ticket, Ahead: v.Ahead}
	case v.Rejected:
		req.Room = engine.RoomInfo{State: engine.RoomRejected}
	default:
		req.Room = engine.RoomInfo{State: engine.RoomFull}
	}
	if v.In {
		return
	}
	rc.room = &v
	d.Action = engine.ActionChallenge
	switch {
	case v.Lot:
		d.Reason = fmt.Sprintf("waiting room: ticket %d, by lot among %d", v.Ticket, v.Waiting)
	case v.Ticket > 0:
		d.Reason = fmt.Sprintf("waiting room: ticket %d, %d ahead", v.Ticket, v.Ahead)
	case v.Rejected:
		d.Reason = "waiting room: full, and no queue (queue: reject)"
	default:
		d.Reason = "waiting room: full, and no page to wait on"
	}
	d.Matches = append(d.Matches, engine.Match{Rule: "waiting-room", Title: "The waiting room is open, and the host is full",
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
	h.Set("Retry-After", strconv.Itoa(retry))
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
	minutes := 0
	if v.Wait > 0 && !full {
		minutes = max(1, int((v.Wait+time.Minute-1)/time.Minute))
	}
	lim := s.limits.Load()
	_ = s.theme(lim, r.Host).In(r.Header.Get("Accept-Language")).Render(w, page.Page{Nonce: nonce, Reference: req.ID,
		Room: &page.Room{Ahead: v.Ahead, Minutes: minutes, Every: int(room.Poll / time.Second),
			Lot: v.Lot, Waiting: max(v.Waiting-1, 0), Full: full}})
}

// AutoBy is who opened a waiting room tempeh opened by itself.
const AutoBy = "tempeh"

// WatchLoad opens a host's waiting room when its upstream is overloaded
// (waiting_room.auto), and keeps it open while it is and for For after:
// the queue eases the load, and the room does not close and open again
// with every breath. A bypass, an attack mode or a waiting room a person
// set for the host, or for all hosts, stays theirs and is not touched.
func (s *Server) WatchLoad(ctx context.Context, now time.Time) {
	lim := s.limits.Load()
	if s.Load == nil || s.Bypass == nil || lim.roomAuto == nil {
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
		case open && (cur.By != AutoBy || cur.Host != host):
			continue // someone else's
		case open && cur.Until.Sub(now) > a.For/2:
			continue // open long enough: written again only now and then
		}
		e := state.Bypass{Host: host, Mode: state.ModeWait, Until: now.Add(a.For), Reason: "upstream overloaded: " + why, By: AutoBy, Created: now}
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
