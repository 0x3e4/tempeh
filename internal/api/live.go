package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// The dashboard's live stream, GET /api/stream: Server-Sent Events that say
// what changed (the config, bans, hosts, lists, ...), never what it is now.
// A dashboard takes the change from the endpoints it reads anyway, where
// roles and privacy.addresses apply as ever, so the stream carries no data
// to keep from anyone. A change made here, by another admin, on another
// worker (shared through Redis or the files) or in tempeh.yaml shows at
// once, without the 15 s poll or a page reload.
//
// One watcher looks at cheap generation counters once a second while
// anyone listens, so a burst of changes (bans during an attack) is one
// event a second at most. The streams are bounded, in all and per person,
// and a stream ends when its sign-in does.

const (
	maxStreams        = 64
	maxStreamsPerUser = 16
	liveTick          = time.Second
)

// liveBeat is how often a quiet stream sends a comment line, which keeps
// proxies from closing it, and checks that its sign-in still holds.
var liveBeat = 25 * time.Second

// adminKinds are only an admin's to hear of: the others may not see them.
var adminKinds = map[string]bool{"tokens": true, "secrets": true}

// liveKinds are what the stream names, besides config and rules.
var liveKinds = []string{"bans", "bypass", "blocklist", "hosts", "routes", "servers", "bots", "shares", "tokens", "secrets", "lists", "mcp", "decisions", "hub"}

type liveStreams struct {
	mu   sync.Mutex
	subs map[*listener]struct{}
	stop chan struct{} // the watcher's, while anyone listens
}

type listener struct {
	user    string
	wake    chan struct{}
	pending map[string]bool // under liveStreams.mu
}

// join adds a listener for user, or says why not: too many streams.
func (a *API) join(user string) (*listener, error) {
	l := &a.live
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.subs) >= maxStreams {
		return nil, fmt.Errorf("%d live streams are open, the most", maxStreams)
	}
	n := 0
	for s := range l.subs {
		if s.user == user {
			n++
		}
	}
	if n >= maxStreamsPerUser {
		return nil, fmt.Errorf("%s has %d live streams open, the most", user, n)
	}
	if l.subs == nil {
		l.subs = map[*listener]struct{}{}
	}
	s := &listener{user: user, wake: make(chan struct{}, 1), pending: map[string]bool{}}
	l.subs[s] = struct{}{}
	if l.stop == nil {
		l.stop = make(chan struct{})
		go a.watch(l.stop)
	}
	return s, nil
}

func (a *API) leave(s *listener) {
	l := &a.live
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.subs, s)
	if len(l.subs) == 0 && l.stop != nil {
		close(l.stop)
		l.stop = nil
	}
}

// take is what changed since the listener last wrote.
func (a *API) take(s *listener) []string {
	a.live.mu.Lock()
	defer a.live.mu.Unlock()
	var out []string
	for _, k := range append([]string{"config", "rules"}, liveKinds...) {
		if s.pending[k] {
			out = append(out, k)
		}
	}
	clear(s.pending)
	return out
}

// tell marks kinds as changed for every listener and wakes it.
func (a *API) tell(kinds []string) {
	a.live.mu.Lock()
	defer a.live.mu.Unlock()
	for s := range a.live.subs {
		for _, k := range kinds {
			s.pending[k] = true
		}
		select {
		case s.wake <- struct{}{}:
		default: // awake already: it takes them all
		}
	}
}

// gens are the generation counters the watcher compares, by kind.
func (a *API) gens() map[string]uint64 {
	e := a.Edge
	if e == nil {
		return map[string]uint64{}
	}
	var hub uint64
	if a.RuleHub != nil {
		hub = a.RuleHub.Nodes().Gen() + a.RuleHub.Inbox().Gen()
	}
	return map[string]uint64{
		"bans": e.Bans.Gen(), "bypass": e.Bypass.Gen(), "blocklist": e.Blocklist.Gen(), "hosts": e.Hosts.Gen(),
		"routes": e.Routes.Gen(), "servers": e.Servers.Gen(), "bots": e.Bots.Gen(), "shares": e.Shares.Gen(),
		"tokens": a.Tokens.Gen(), "secrets": a.Secrets.Gen(), "lists": e.Feeds.Gen(), "mcp": a.MCP.Gen(),
		"decisions": e.Events.Gen(), "hub": hub,
	}
}

func (a *API) rulesNow() *engine.RuleSet {
	if a.Edge == nil || a.Edge.Engine == nil {
		return nil
	}
	return a.Edge.Engine.Rules()
}

// watch compares the counters once a tick until stop, and tells what moved.
// A new config or rule set is a new pointer: every reload makes one.
func (a *API) watch(stop chan struct{}) {
	t := time.NewTicker(liveTick)
	defer t.Stop()
	cfg, rules, gens := a.Config(), a.rulesNow(), a.gens()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		var kinds []string
		if c := a.Config(); c != cfg {
			cfg = c
			kinds = append(kinds, "config")
		}
		if r := a.rulesNow(); r != rules {
			rules = r
			kinds = append(kinds, "rules")
		}
		now := a.gens()
		for _, k := range liveKinds {
			if now[k] != gens[k] {
				kinds = append(kinds, k)
			}
		}
		gens = now
		if len(kinds) > 0 {
			a.tell(kinds)
		}
	}
}

// stream serves GET /api/stream to a signed-in dashboard (the dashboard's
// handler refused anyone else): ready at once, change with what changed,
// a comment line every liveBeat, and signed-out when the sign-in has ended
// or its role is gone, then it closes. Too many streams: 503, and the
// dashboard polls as before.
func (a *API) stream(w http.ResponseWriter, r *http.Request) {
	p, _ := a.identify(r)
	s, err := a.join(p.user)
	if err != nil {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer a.leave(s)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{}) // a stream outlives any write timeout
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no") // nginx: no buffering
	w.WriteHeader(http.StatusOK)
	send := func(text string) bool {
		if _, err := fmt.Fprint(w, text); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: 5000\n\nevent: ready\ndata: {}\n\n") {
		return
	}
	beat := time.NewTicker(liveBeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.wake:
			var kinds []string
			for _, k := range a.take(s) {
				if !adminKinds[k] || p.role >= RoleAdmin {
					kinds = append(kinds, k)
				}
			}
			if len(kinds) == 0 {
				continue
			}
			data, _ := json.Marshal(map[string][]string{"kinds": kinds})
			if !send("event: change\ndata: " + string(data) + "\n\n") {
				return
			}
		case <-beat.C:
			if q, ok := a.identify(r); !ok || q.role == RoleNone {
				send("event: signed-out\ndata: {}\n\n")
				return
			}
			if !send(": beat\n\n") {
				return
			}
		}
	}
}
