package edge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// setBalance sets how u spreads requests (config.Balance). cookie is the
// sticky cookie's name unless the balance names one. Every address gets
// an id, a hash of the cookie's name and its URL, the same on every
// worker, which picks it for a client (sticky: client); the sticky cookie
// names it by cookieID.
func (u *upstream) setBalance(b config.Balance, cookie string) {
	u.method, u.slowStart, u.sticky = b.Method, b.SlowStart, b.Sticky
	u.cookie = cookie
	if b.Cookie != "" {
		u.cookie = b.Cookie
	}
	for _, t := range u.targets {
		sum := sha256.Sum256([]byte(u.cookie + "\x00" + t.url.String()))
		t.id = hex.EncodeToString(sum[:6])
	}
}

// keyedID is an address's name in the sticky cookie under one key.
type keyedID struct {
	key *[]byte
	id  string
}

// cookieID is the name of t in the sticky cookie: a MAC of the cookie's
// name and t's URL under the key every worker shares (the challenge key),
// so it is the same on every worker and says nothing about where t is.
// An unkeyed hash would: internal addresses are few enough to try them all
// (10.20.0.0/16 on port 8080 in milliseconds).
func (u *upstream) cookieID(t *target) string {
	var key *[]byte
	if u.key != nil {
		key = u.key()
	}
	if key == nil {
		return t.id // no key yet (a hand-made Server)
	}
	if c := t.cookieID.Load(); c != nil && c.key == key {
		return c.id
	}
	m := hmac.New(sha256.New, *key)
	m.Write([]byte("sticky\x00" + u.cookie + "\x00" + t.url.String()))
	id := hex.EncodeToString(m.Sum(nil)[:9])
	t.cookieID.Store(&keyedID{key: key, id: id})
	return id
}

// minWarmth is the share an address that just came back starts with.
const minWarmth = 0.05

// warmth is the share of its weight an address takes at now: all of it,
// or with slow_start a share that grows from minWarmth to all over
// slowStart after it came back.
func (t *target) warmth(now int64, slowStart time.Duration) float64 {
	since := t.upSince.Load()
	if slowStart <= 0 || since == 0 {
		return 1
	}
	f := float64(now-since) / float64(slowStart)
	if f >= 1 {
		t.upSince.CompareAndSwap(since, 0)
		return 1
	}
	return max(f, minWarmth)
}

// cameBack starts an address's slow start: it answers again, or passes its
// health check again.
func (u *upstream) cameBack(t *target) {
	if u.slowStart > 0 {
		t.upSince.Store(time.Now().UnixNano())
	}
}

// usable says the address may take a new request now: not tried for it
// yet, not left out, and neither drained nor in maintenance.
func (u *upstream) usable(i int, tried []bool, now int64) bool {
	return !tried[i] && !u.targets[i].out(now) && u.hold(u.targets[i]) == ""
}

// hold is what the address is held in (state.ServerDrain,
// state.ServerMaintenance, or ""). An address that is let go starts a
// slow start, as one that comes back after failing.
func (u *upstream) hold(t *target) string {
	h := ""
	if u.holdOf != nil {
		h = u.holdOf(t.addr)
	}
	if h != "" {
		t.held.Store(true)
	} else if t.held.CompareAndSwap(true, false) {
		u.cameBack(t)
	}
	return h
}

// stuck is the address the request's sticky cookie names, if it may take
// the request: a drained one still takes the visitors stuck to it, one in
// maintenance does not. -1 otherwise.
func (u *upstream) stuck(rc *reqCtx, tried []bool, now int64) int {
	if u.sticky != config.StickyCookie || rc == nil || rc.sticky == "" {
		return -1
	}
	for i, t := range u.targets {
		if u.cookieID(t) == rc.sticky && !tried[i] && !t.out(now) && u.hold(t) != state.ServerMaintenance {
			return i
		}
	}
	return -1
}

// byClient picks by the client's address (sticky: client), with
// rendezvous hashing: every address scores the client, the highest takes
// it, so an address leaving moves only its own clients. Weights count:
// weight 2 takes about twice the clients of weight 1. -1 without a client.
func (u *upstream) byClient(rc *reqCtx, tried []bool, now int64) int {
	if rc == nil || rc.req == nil || rc.req.ClientIP == "" {
		return -1
	}
	key := clientKey(rc.req.ClientIP) // an IPv6 client by its /64
	best, bestScore := -1, 0.0
	for i, t := range u.targets {
		if t.backup || !u.usable(i, tried, now) {
			continue
		}
		h := fnv.New64a()
		io.WriteString(h, key)
		h.Write([]byte{0})
		io.WriteString(h, t.id)
		x := (float64(h.Sum64()>>11) + 0.5) / (1 << 53) // in (0, 1)
		score := float64(t.weight) / -math.Log(x)
		if best < 0 || score > bestScore {
			best, bestScore = i, score
		}
	}
	return best
}

// leastConn picks the address with the fewest requests in flight for its
// weight (and its warmth, during a slow start); a tie goes to the next in
// turn. -1 when none may take it.
func (u *upstream) leastConn(tried []bool, now int64) int {
	n := len(u.targets)
	start := int(u.next.Add(1) % uint64(n))
	best, bestLoad := -1, 0.0
	for k := range n {
		i := (start + k) % n
		t := u.targets[i]
		if t.backup || !u.usable(i, tried, now) {
			continue
		}
		load := float64(t.inflight.Load()+1) / (float64(t.weight) * t.warmth(now, u.slowStart))
		if best < 0 || load < bestLoad {
			best, bestLoad = i, load
		}
	}
	return best
}

// inTurn picks the next address in turn by weight (round_robin). One in a
// slow start takes its turn as often as its warmth says, and passes it on
// otherwise. -1 when none may take it.
func (u *upstream) inTurn(tried []bool, now int64) int {
	n := len(u.order)
	start := int(u.next.Add(1) % uint64(n))
	first := -1
	for k := range n {
		i := u.order[(start+k)%n]
		if !u.usable(i, tried, now) {
			continue
		}
		if first < 0 {
			first = i
		}
		if w := u.targets[i].warmth(now, u.slowStart); w >= 1 || rand.Float64() < w {
			return i
		}
	}
	return first // every usable one passed its turn on: the first still takes it
}

// inFlight counts a request at an address until its response is done:
// its body closed, or, for an upgraded connection, the connection.
type inFlight struct {
	io.ReadCloser
	once sync.Once
	done func()
}

func (f *inFlight) Close() error {
	err := f.ReadCloser.Close()
	f.once.Do(f.done)
	return err
}

// Write lets an upgraded connection's body be written through.
func (f *inFlight) Write(p []byte) (int, error) {
	if w, ok := f.ReadCloser.(io.Writer); ok {
		return w.Write(p)
	}
	return 0, io.ErrClosedPipe
}

// stickTo makes the visitor's next requests go to t (sticky: cookie),
// unless its cookie names t already.
func (u *upstream) stickTo(rc *reqCtx, t *target) {
	id := u.cookieID(t)
	if u.sticky != config.StickyCookie || rc == nil || rc.sticky == id {
		return
	}
	c := &http.Cookie{Name: u.cookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: rc.req != nil && rc.req.Scheme == "https"}
	rc.stickCookie = c.String() // the proxy adds it, past the cache (ModifyResponse)
}
