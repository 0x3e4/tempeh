package edge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// With the waiting room open for a host and one place, the first browser
// comes in, the next waits on the waiting page and gets in when the place
// frees; a script gets 503; what the rules refuse stays refused; other
// hosts never wait.
func TestWaitingRoom(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	h.srv.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute} })
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
	browser := func(ip string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := h.front.Client()
		return &http.Client{Transport: c.Transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	get := func(c *http.Client, ip, host, path string, page bool) (*http.Response, string, engine.Request) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = host
		hdr := browserHeaders
		if !page {
			hdr = map[string]string{"User-Agent": "curl/8.4.0", "Accept": "*/*"}
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		evs := h.srv.Events.Recent(1, nil)
		return resp, string(b), evs[0].Request
	}
	ann, bob := browser("198.51.100.1"), browser("203.0.113.2")
	resp, _, req := get(ann, "198.51.100.1", "shop.example.com", "/", true)
	if resp.StatusCode != 200 || req.Room.State != engine.RoomLetIn {
		t.Fatalf("the first: %d %+v", resp.StatusCode, req.Room)
	}
	if resp, _, req := get(ann, "198.51.100.1", "shop.example.com", "/page", true); resp.StatusCode != 200 || req.Room.State != engine.RoomInside {
		t.Fatalf("the first again: %d %+v", resp.StatusCode, req.Room)
	}
	resp, body, req := get(bob, "203.0.113.2", "shop.example.com", "/", true)
	if resp.StatusCode != 200 || req.Room.State != engine.RoomWaiting || req.Room.Ticket != 1 || !strings.Contains(body, `http-equiv="refresh"`) ||
		!strings.Contains(body, "You are in the queue") || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("the second waits: %d %+v %q", resp.StatusCode, req.Room, body[:min(len(body), 200)])
	}
	if ev := h.srv.Events.Recent(1, nil)[0]; ev.Decision.Action != engine.ActionChallenge || !matched(ev, "waiting-room") {
		t.Errorf("the decision: %+v", ev.Decision)
	}
	// A script, while it is full: 503, told when to come back.
	if resp, _, req := get(http.DefaultClient, "192.0.2.9", "shop.example.com", "/api", false); resp.StatusCode != 503 || req.Room.State != engine.RoomFull || resp.Header.Get("Retry-After") == "" {
		t.Errorf("a script: %d %+v", resp.StatusCode, req.Room)
	}
	// What a rule blocks is blocked, not queued.
	if resp, _, req := get(bob, "203.0.113.2", "shop.example.com", "/.env", true); resp.StatusCode != 403 || req.Room.State != "" {
		t.Errorf("a blocked request: %d %+v", resp.StatusCode, req.Room)
	}
	// Another host has no room open.
	if resp, _, req := get(bob, "203.0.113.2", "blog.example.com", "/", true); resp.StatusCode != 200 || req.Room.State != "" {
		t.Errorf("another host: %d %+v", resp.StatusCode, req.Room)
	}
	// The first leaves: after Idle and a tick, the second's turn (its page did
	// not ask meanwhile here, so it may come in as anyone: the room is free).
	later := time.Now().Add(time.Minute + 2*time.Second)
	h.srv.Room.Tick(context.Background(), later)
	h.srv.Room.Tick(context.Background(), later.Add(time.Second))
	if resp, _, req := get(bob, "203.0.113.2", "shop.example.com", "/", true); resp.StatusCode != 200 || req.Room.State != engine.RoomLetIn {
		t.Errorf("the second's turn: %d %+v", resp.StatusCode, req.Room)
	}
	// Closed: nobody waits.
	h.srv.Bypass.Remove("shop.example.com")
	if resp, _, req := get(browser("192.0.2.50"), "192.0.2.50", "shop.example.com", "/", true); resp.StatusCode != 200 || req.Room.State != "" {
		t.Errorf("closed: %d %+v", resp.StatusCode, req.Room)
	}
}

// With waiting_room.auto, a host whose upstream is overloaded gets its
// waiting room opened by tempeh, kept open for `for`, and written again
// only now and then; one a person set is not touched.
func TestWaitingRoomOpensItself(t *testing.T) {
	h := newHarness(t, "waiting_room: {auto: {in_flight: 1, for: 10m}}\n")
	h.srv.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute} })
	h.srv.Load = room.NewLoad()
	host := stats.Host(strings.TrimPrefix(h.front.URL, "http://"))
	// One request held at the upstream: at the threshold.
	go func() {
		resp, err := h.front.Client().Get(h.front.URL + "/slow")
		if err == nil {
			resp.Body.Close()
		}
	}()
	for i := 0; i < 400 && h.srv.Load.Measures(time.Now())[host].InFlight == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	now := time.Now()
	h.srv.WatchLoad(context.Background(), now)
	b, ok := h.srv.Bypass.Active(host)
	if !ok || b.Mode != state.ModeWait || b.By != AutoBy || !strings.Contains(b.Reason, "requests at the upstream at once: 1") ||
		b.Until.Sub(now) != 10*time.Minute {
		t.Fatalf("opened: %v %+v", ok, b)
	}
	// Still overloaded a minute later: not written again yet.
	h.srv.WatchLoad(context.Background(), now.Add(time.Minute))
	if b2, _ := h.srv.Bypass.Active(host); !b2.Until.Equal(b.Until) {
		t.Errorf("written again early: %v", b2.Until)
	}
	// Past half its while: kept open, from now.
	h.srv.WatchLoad(context.Background(), now.Add(6*time.Minute))
	if b2, _ := h.srv.Bypass.Active(host); !b2.Until.Equal(now.Add(16*time.Minute)) || !b2.Created.Equal(b.Created) {
		t.Errorf("kept open: %+v", b2)
	}
	// A person's bypass for all hosts stays theirs.
	h.srv.Bypass.Remove(host)
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Until: now.Add(time.Hour), By: "ann"})
	h.srv.WatchLoad(context.Background(), now)
	if b2, _ := h.srv.Bypass.Active(host); b2.By != "ann" || b2.Mode != "" {
		t.Errorf("a person's bypass: %+v", b2)
	}
	// A person named as tempeh is: their attack mode, near its end, stays
	// theirs and stays attack mode.
	h.srv.Bypass.Remove(state.AllHosts)
	h.srv.Bypass.Set(state.Bypass{Host: host, Mode: state.ModeAttack, Until: now.Add(time.Minute), By: AutoBy, Reason: "by hand"})
	h.srv.WatchLoad(context.Background(), now)
	if b2, _ := h.srv.Bypass.Active(host); b2.Mode != state.ModeAttack || b2.Reason != "by hand" {
		t.Errorf("a person's attack mode, as tempeh's: %+v", b2)
	}
	close(h.hold)
	for i := 0; i < 400 && h.srv.Load.Measures(time.Now())[host].InFlight != 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if m := h.srv.Load.Measures(time.Now())[host]; m.InFlight != 0 || m.Answers != 1 {
		t.Errorf("after the answer: %+v", m)
	}
}

// An upload the client breaks off is its doing, not the upstream's: it
// counts as no failure of the upstream, and opens no waiting room.
func TestAbortedUploadsAreNoUpstreamFailure(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nwaiting_room: {auto: {errors: 30, for: 10m}}\n")
	h.srv.Load = room.NewLoad()
	addr := strings.TrimPrefix(h.front.URL, "http://")
	const host = "shop.example.com"
	for i := range 10 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000000\r\nX-Forwarded-For: 198.51.100.%d\r\n\r\n", host, browserUA, 10+i)
		conn.Write([]byte(strings.Repeat("a", 200<<10)))
		time.Sleep(30 * time.Millisecond)
		conn.Close()
	}
	// Not even counted as answers: the client ended them, and answers
	// that did not fail would thin the share of those that did.
	var m room.Measure
	for range 400 {
		if m = h.srv.Load.Measures(time.Now())[host]; h.srv.Counters.UpstreamErrs.Load() >= 10 && m.InFlight == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.srv.Counters.UpstreamErrs.Load() < 10 || m.InFlight != 0 || m.Answers != 0 || m.Failed != 0 {
		t.Errorf("aborted uploads: %d ended, %+v", h.srv.Counters.UpstreamErrs.Load(), m)
	}
	h.srv.WatchLoad(context.Background(), time.Now())
	if b, ok := h.srv.Bypass.Active(host); ok {
		t.Errorf("the waiting room opened: %+v", b)
	}
}

// queue: reject turns away a browser when the host is full, with a page
// that says to come back; queue: random has it wait by lot.
func TestWaitingRoomQueues(t *testing.T) {
	for _, q := range []string{room.QueueReject, room.QueueRandom} {
		h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
		h.srv.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute, Queue: q} })
		h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
		get := func(ip string) (*http.Response, string) {
			t.Helper()
			req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
			req.Host = "shop.example.com"
			for k, v := range browserHeaders {
				req.Header.Set(k, v)
			}
			req.Header.Set("X-Forwarded-For", ip)
			resp, err := h.front.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return resp, string(b)
		}
		get("198.51.100.1") // takes the one place
		resp, body := get("203.0.113.2")
		switch q {
		case room.QueueReject:
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "Full right now") || strings.Contains(body, `http-equiv="refresh"`) {
				t.Errorf("reject: %d %q", resp.StatusCode, body[:min(len(body), 300)])
			}
		case room.QueueRandom:
			if resp.StatusCode != 200 || !strings.Contains(body, "Places are given by lot") || !strings.Contains(body, `http-equiv="refresh"`) {
				t.Errorf("random: %d %q", resp.StatusCode, body[:min(len(body), 300)])
			}
		}
	}
}

// waiting_room.json: a client that asks for JSON waits with a ticket and is
// told where it stands; without it, such a client is turned away.
func TestWaitingRoomJSON(t *testing.T) {
	for _, on := range []bool{true, false} {
		h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
		h.srv.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute, JSON: on} })
		h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
		ask := func(ip, accept string) (*http.Response, string) {
			t.Helper()
			req, _ := http.NewRequest("GET", h.front.URL+"/api/items", nil)
			req.Host = "shop.example.com"
			req.Header.Set("User-Agent", browserUA)
			req.Header.Set("Accept", accept)
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("X-Forwarded-For", ip)
			resp, err := h.front.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return resp, string(b)
		}
		h.srv.Room.Visit(context.Background(), "shop.example.com", nil, "198.51.100.1", true, time.Now()) // a browser takes the one place
		resp, body := ask("203.0.113.2", "application/json, text/plain;q=0.5")
		if !on {
			if resp.StatusCode != 503 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
				t.Errorf("off: %d %q", resp.StatusCode, body)
			}
			continue
		}
		var out RoomJSON
		if err := json.Unmarshal([]byte(body), &out); err != nil || resp.StatusCode != 503 || out.WaitingRoom.State != "waiting" ||
			out.WaitingRoom.Ticket != 1 || out.WaitingRoom.RetrySeconds != 15 || resp.Header.Get("Retry-After") != "15" {
			t.Errorf("on: %d %q %+v", resp.StatusCode, body, out)
		}
		if !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), ";"), "tempeh_room=") {
			t.Errorf("no ticket kept: %v", resp.Header.Values("Set-Cookie"))
		}
		// */* is no asking for JSON.
		if resp, _ := ask("203.0.113.3", "*/*"); !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
			t.Errorf("*/*: %v", resp.Header)
		}
	}
}

func TestAcceptsJSON(t *testing.T) {
	for accept, want := range map[string]bool{
		"application/json": true, "text/html, application/json;q=0.9": true, "application/problem+json": true,
		"*/*": false, "application/json;q=0": false, "": false, "text/html": false,
	} {
		if acceptsJSON(accept) != want {
			t.Errorf("%q: %v", accept, !want)
		}
	}
}

// With json on, a JSON client takes no place while there is room; when it
// has to wait, it keeps its ticket by its cookie; with no queue it is told
// it was turned away.
func TestWaitingRoomJSONWaits(t *testing.T) {
	queue := room.QueueFIFO
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	h.srv.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute, JSON: true, Queue: queue} })
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
	jar, _ := cookiejar.New(nil)
	app := &http.Client{Transport: h.front.Client().Transport, Jar: jar}
	ask := func(c *http.Client, ip string) (*http.Response, RoomJSON) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+"/api/items", nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out RoomJSON
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return resp, out
	}
	// Room to spare: through, and no place taken.
	if resp, _ := ask(app, "203.0.113.2"); resp.StatusCode != 200 {
		t.Fatalf("with room: %d", resp.StatusCode)
	}
	if v := h.srv.Room.Visit(context.Background(), "shop.example.com", nil, "198.51.100.1", true, time.Now()); !v.In {
		t.Fatalf("the place was taken by the app: %+v", v)
	}
	// Full now: the app waits with a ticket, and keeps it.
	resp, out := ask(app, "203.0.113.2")
	if resp.StatusCode != 503 || out.WaitingRoom.State != "waiting" || out.WaitingRoom.Ticket != 1 {
		t.Fatalf("full: %d %+v", resp.StatusCode, out)
	}
	if _, again := ask(app, "203.0.113.2"); again.WaitingRoom.Ticket != 1 {
		t.Errorf("asked again: %+v", again)
	}
	// No queue: turned away, told when to come back.
	queue = room.QueueReject
	resp, out = ask(http.DefaultClient, "203.0.113.9")
	if resp.StatusCode != 503 || out.WaitingRoom.State != "rejected" || out.WaitingRoom.RetrySeconds < 30 {
		t.Errorf("rejected: %d %+v", resp.StatusCode, out)
	}
}

// A ticket let in says how long it waited: from when its cookie was given.
func TestWaitingRoomWaited(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	store := room.NewMemory()
	h.srv.Room = room.New(store, func(string) room.Options { return room.Options{Active: 1, Idle: 10 * time.Minute} })
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
	h.srv.Room.Visit(context.Background(), "shop.example.com", nil, "198.51.100.1", true, time.Now()) // the one place
	jar, _ := cookiejar.New(nil)
	bob := &http.Client{Transport: h.front.Client().Transport, Jar: jar}
	get := func() engine.Request {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = "shop.example.com"
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", "203.0.113.2")
		resp, err := bob.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body) // the decision is kept once the answer is written
		resp.Body.Close()
		return h.srv.Events.Recent(1, nil)[0].Request
	}
	if r := get(); r.Room.State != engine.RoomWaiting || r.Room.Ticket != 1 {
		t.Fatalf("bob waits: %+v", r.Room)
	}
	u, _ := url.Parse("http://shop.example.com/") // the client keeps cookies by Host
	ticket := jar.Cookies(u)
	if len(ticket) == 0 {
		t.Fatal("no ticket cookie")
	}
	// Its turn: the place held for it, the queue moved past it.
	ctx := context.Background()
	store.Served(ctx, "shop.example.com", 1)
	store.Mark(ctx, "shop.example.com", time.Now().Add(-10*time.Minute+45*time.Second), "t1") // held as the queue holds it
	h.srv.Room.Tick(ctx, time.Now())
	r := get()
	if r.Room.State != engine.RoomLetIn || r.Room.Ticket != 1 || r.Room.Waited < 0 || r.Room.Waited > 5 {
		t.Errorf("let in: %+v", r.Room)
	}
	if o := Observation(&h.srv.Events.Recent(1, nil)[0]); o.RoomState != engine.RoomLetIn {
		t.Errorf("observation %+v", o.RoomState)
	}
	// Inside now: its next request is no second let-in.
	if r := get(); r.Room.State != engine.RoomInside || r.Room.Waited != 0 {
		t.Errorf("inside: %+v", r.Room)
	}
	// The old ticket cookie, sent again, finds its place: inside, not let
	// in again, and no wait counted twice.
	old, _ := cookiejar.New(nil)
	old.SetCookies(u, ticket)
	bob.Jar = old
	if r := get(); r.Room.State != engine.RoomInside || r.Room.Waited != 0 {
		t.Errorf("old ticket cookie: %+v", r.Room)
	}
}

// An event opens the room by itself, no bypass set: before it starts, a
// browser waits on the page that says when it opens, an app asking JSON
// is told it waits for the event, and the decision names it. A bypass a
// person set for the host goes over the event.
func TestWaitingRoomEvent(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	start := time.Now().Add(20 * time.Minute)
	ev := room.Event{Name: "launch", Start: start, End: start.Add(time.Hour), Prequeue: time.Hour, Shuffle: true}
	h.srv.Room = room.New(room.NewMemory(), func(host string) room.Options {
		o := room.Options{Active: 100, Idle: time.Minute, JSON: true}
		if host == "shop.example.com" {
			o.Events = []room.Event{ev}
		}
		return o
	})
	get := func(host, ip, accept string) (*http.Response, string, engine.Request) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Sec-Fetch-Dest", "empty")
		}
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b), h.srv.Events.Recent(1, nil)[0].Request
	}
	resp, body, r := get("shop.example.com", "203.0.113.2", "")
	if resp.StatusCode != 200 || r.Room.State != engine.RoomPrequeue || r.Room.Event != "launch" || r.Room.Ticket != 1 {
		t.Fatalf("a browser before the start: %d %+v", resp.StatusCode, r.Room)
	}
	if !strings.Contains(body, "drawn by lot") || !strings.Contains(body, "Opens in about 20 min") {
		t.Errorf("the page: %s", body)
	}
	resp, body, _ = get("shop.example.com", "203.0.113.3", "application/json")
	var out RoomJSON
	if err := json.Unmarshal([]byte(body), &out); err != nil || resp.StatusCode != 503 || out.WaitingRoom.State != "prequeue" ||
		strings.Contains(body, "launch") || !out.WaitingRoom.Shuffle || out.WaitingRoom.StartsAt != start.UTC().Format(time.RFC3339) ||
		out.WaitingRoom.Ticket != 2 || out.WaitingRoom.Waiting != 1 {
		t.Errorf("an app before the start: %d %s", resp.StatusCode, body)
	}
	// Another host: no event, no room.
	if resp, _, r := get("blog.example.com", "203.0.113.2", ""); resp.StatusCode != 200 || r.Room.State != "" {
		t.Errorf("another host: %d %+v", resp.StatusCode, r.Room)
	}
	// A bypass a person set goes over the event.
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Until: time.Now().Add(time.Hour)})
	if resp, _, r := get("shop.example.com", "203.0.113.4", ""); resp.StatusCode != 200 || r.Room.State != "" {
		t.Errorf("bypassed: %d %+v", resp.StatusCode, r.Room)
	}
}

// A room of its own for a host's paths (waiting_room.rooms): always open,
// it lets in up to its own number and queues the rest, whatever the host's
// room does; its pass is its own; no spelling of its paths goes past it; a
// path of waiting_room.except waits nowhere, though the host's room is
// open; one not always open is open with the host's; a bypass a person set
// goes over it.
func TestWaitingRoomPaths(t *testing.T) {
	const rooms = "trusted_proxies: [127.0.0.1]\nwaiting_room:\n  active: 100\n  rooms:\n" +
		"    - {name: checkout, host: shop.example.com, paths: [/checkout/**, /cart], always: true, active: 1}\n" +
		"    - {name: account, host: shop.example.com, paths: [/account/**], active: 1}\n" +
		"  except: [/assets/**, /checkout/ping]\n"
	h := newHarness(t, rooms)
	h.srv.Room = room.New(room.NewMemory(), h.cfg.RoomFor)
	jarOf := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Transport: h.front.Client().Transport, Jar: jar}
	}
	get := func(c *http.Client, ip, path string) (*http.Response, engine.Request) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = "shop.example.com"
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp, h.srv.Events.Recent(1, nil)[0].Request
	}
	ann, bob := jarOf(), jarOf()
	// The host's room is shut: the checkout room is open by itself.
	if resp, r := get(ann, "198.51.100.1", "/checkout/pay"); resp.StatusCode != 200 || r.Room.State != engine.RoomLetIn || r.Room.Room != "checkout" {
		t.Fatalf("the first at checkout: %d %+v", resp.StatusCode, r.Room)
	}
	if resp, r := get(bob, "203.0.113.2", "/cart"); resp.StatusCode != 200 || r.Room.State != engine.RoomWaiting || r.Room.Room != "checkout" {
		t.Fatalf("the second, full: %d %+v", resp.StatusCode, r.Room)
	}
	if resp, r := get(bob, "203.0.113.2", "/"); resp.StatusCode != 200 || r.Room.State != "" {
		t.Errorf("the rest of the host, its room shut: %d %+v", resp.StatusCode, r.Room)
	}
	u, _ := url.Parse("http://shop.example.com/") // the client keeps cookies by Host
	var names []string
	for _, c := range ann.Jar.Cookies(u) {
		names = append(names, c.Name)
	}
	if !slices.Contains(names, "tempeh_room_checkout") || slices.Contains(names, "tempeh_room") {
		t.Errorf("cookies %v", names)
	}
	// Spelled otherwise, still the checkout room's.
	for i, p := range []string{"//checkout/pay", "/Checkout/pay", "/checkout;jsessionid=1/pay", "/x/../checkout/pay", "/CART",
		"/x/..;/checkout/pay", "/assets/..;x=1/checkout/pay", "/checkout/..;/public", "/chec%E2%84%AAout/pay"} {
		c := jarOf()
		if _, r := get(c, fmt.Sprintf("192.0.2.%d", i+1), p); r.Room.Room != "checkout" || r.Room.State != engine.RoomWaiting {
			t.Errorf("%s: %+v", p, r.Room)
		}
	}
	// Except: no room; but not spelled otherwise.
	if _, r := get(jarOf(), "192.0.2.50", "/checkout/ping"); r.Room.State != "" {
		t.Errorf("an except path: %+v", r.Room)
	}
	for i, p := range []string{"/checkout/./ping", "/checkout%2Fping", "/checkout/p%69ng", "/Checkout/ping"} {
		if _, r := get(jarOf(), fmt.Sprintf("192.0.2.%d", 60+i), p); r.Room.State != engine.RoomWaiting {
			t.Errorf("an except path spelled otherwise, %s: %+v", p, r.Room)
		}
	}
	// The host's room open: its pass is none in the checkout room, and the
	// account room opens with it; except still waits nowhere.
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
	carl := jarOf()
	if _, r := get(carl, "198.51.100.9", "/"); r.Room.State != engine.RoomLetIn || r.Room.Room != "" {
		t.Fatalf("the host's room: %+v", r.Room)
	}
	if _, r := get(carl, "198.51.100.9", "/checkout/pay"); r.Room.State != engine.RoomWaiting {
		t.Errorf("a pass of the host's room at checkout: %+v", r.Room)
	}
	if _, r := get(carl, "198.51.100.9", "/account/orders"); r.Room.State != engine.RoomLetIn || r.Room.Room != "account" {
		t.Errorf("the account room, open with the host's: %+v", r.Room)
	}
	if _, r := get(jarOf(), "192.0.2.52", "/assets/app.js"); r.Room.State != "" {
		t.Errorf("assets: %+v", r.Room)
	}
	// The rooms' cookies stay with tempeh; the site's own go on.
	req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
	req.Host = "shop.example.com"
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.Header.Set("Cookie", "tempeh_room=a; app=1; tempeh_room_checkout=b; tempeh_room_account=c; tempeh_room_gone=d")
	if resp, err := h.front.Client().Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("with cookies: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}
	if c := h.lastHdr.Values("Cookie"); fmt.Sprint(c) != "[app=1]" {
		t.Errorf("cookies the upstream got: %q", c)
	}
	// A bypass a person set: no room at all.
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Until: time.Now().Add(time.Hour)})
	if _, r := get(jarOf(), "192.0.2.53", "/checkout/pay"); r.Room.State != "" {
		t.Errorf("bypassed: %+v", r.Room)
	}
}

// With features.waiting_room false, nobody waits: not in a room left open
// by hand, which waives no rule either, and tempeh opens none by itself
// when the upstream is overloaded.
func TestWaitingRoomTurnedOff(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nfeatures: {waiting_room: false}\nwaiting_room: {auto: {in_flight: 1, for: 10m}}\n")
	h.srv.Room = room.New(room.NewMemory(), func(string) room.Options { return room.Options{Active: 1, Idle: time.Minute} })
	h.srv.Load = room.NewLoad()
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example.com", Mode: state.ModeWait, Until: time.Now().Add(time.Hour)})
	get := func(ip, path string) (*http.Response, engine.Request) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = "shop.example.com"
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp, h.srv.Events.Recent(1, nil)[0].Request
	}
	for _, ip := range []string{"198.51.100.1", "203.0.113.2", "192.0.2.9"} {
		if resp, req := get(ip, "/"); resp.StatusCode != 200 || req.Room.State != "" {
			t.Errorf("%s waited: %d %+v", ip, resp.StatusCode, req.Room)
		}
	}
	// The room left open is no bypass: what a rule blocks stays blocked.
	if resp, _ := get("203.0.113.2", "/.env"); resp.StatusCode != 403 {
		t.Errorf("a blocked request: %d", resp.StatusCode)
	}
	// Nor does it stand in for a wider one: an attack mode on every host
	// holds there, a bypass on every host waives nothing there.
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Until: time.Now().Add(time.Hour)})
	if resp, _ := get("203.0.113.2", "/.env"); resp.StatusCode != 403 {
		t.Errorf("a wider bypass let it through: %d", resp.StatusCode)
	}
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Mode: state.ModeAttack, Until: time.Now().Add(time.Hour)})
	if resp, _ := get("192.0.2.77", "/"); resp.StatusCode == 200 {
		t.Errorf("attack mode on every host passed over: %d", resp.StatusCode)
	}
	h.srv.Bypass.Remove(state.AllHosts)
	// Overloaded: no room opened by itself.
	h.srv.Bypass.Remove("shop.example.com")
	host := stats.Host(strings.TrimPrefix(h.front.URL, "http://"))
	go func() {
		if resp, err := h.front.Client().Get(h.front.URL + "/slow"); err == nil {
			resp.Body.Close()
		}
	}()
	for i := 0; i < 400 && h.srv.Load.Measures(time.Now())[host].InFlight == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	h.srv.WatchLoad(context.Background(), time.Now())
	if b, ok := h.srv.Bypass.Active(host); ok {
		t.Errorf("opened by itself: %+v", b)
	}
	close(h.hold)
}
