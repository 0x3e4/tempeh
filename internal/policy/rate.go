package policy

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"cel.dev/cel-go/cel"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
)

// Rate makes a rule count: it only matches once its condition held more than
// Limit times in Window for the same key. So the condition says what to
// count, and the rule's action what to do about too many.
type Rate struct {
	Limit  int           `yaml:"limit"`
	Window time.Duration `yaml:"window"` // default 1m
	// By is a CEL expression for what to count per, such as req.path or
	// client.ip + req.host_normalized. Default: the client, an IPv4 address
	// or IPv6 /64.
	By string `yaml:"by"`
}

const maxRateWindow = 24 * time.Hour

// maxRateKeys bounds a rule's counts: keys come from clients. A key
// dropped early counts from zero again.
const maxRateKeys = 100_000

type rateBucket struct {
	slot      int64
	cur, prev int
}

// rateCounter counts over two windows, the older one weighted by how much
// of it is still inside. Time comes from the request, so replaying recorded
// traffic against a rule gives the counts it had.
type rateCounter struct {
	mu   sync.Mutex
	keys map[string]*rateBucket
	size int64
}

func newRateCounter(window time.Duration) *rateCounter {
	return &rateCounter{keys: map[string]*rateBucket{}, size: int64(window)}
}

// peek is add without adding: what the count would be with one more.
func (c *rateCounter) peek(key string, now time.Time) int {
	n := now.UnixNano()
	slot, into := n/c.size, float64(n%c.size)/float64(c.size)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch b := c.keys[key]; {
	case b == nil:
		return 1
	case slot == b.slot:
		return b.cur + 1 + int(float64(b.prev)*(1-into))
	case slot == b.slot+1:
		return 1 + int(float64(b.cur)*(1-into))
	}
	return 1
}

func (c *rateCounter) add(key string, now time.Time) int {
	n := now.UnixNano()
	slot, into := n/c.size, float64(n%c.size)/float64(c.size)
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.keys[key]
	if b == nil {
		if len(c.keys) >= maxRateKeys {
			scanned := 0
			for k, old := range c.keys {
				if old.slot < slot-1 || scanned == 64 {
					delete(c.keys, k)
					break
				}
				scanned++
			}
		}
		b = &rateBucket{slot: slot}
		c.keys[key] = b
	}
	switch {
	case slot == b.slot:
	case slot == b.slot+1:
		b.prev, b.cur, b.slot = b.cur, 0, slot
	default: // long gone, or a replay running backwards
		b.prev, b.cur, b.slot = 0, 0, slot
	}
	b.cur++
	return b.cur + int(float64(b.prev)*(1-into))
}

// rateCounters keeps a rule's counts across reloads, which happen for reasons
// that have nothing to do with the client being counted.
var rateCounters sync.Map

func counterFor(file string, s *Spec, window time.Duration) *rateCounter {
	if file == "" { // a rule being tested counts on its own
		return newRateCounter(window)
	}
	key := fmt.Sprintf("%s|%s|%s|%s", file, s.ID, window, s.Rate.By)
	c, _ := rateCounters.LoadOrStore(key, newRateCounter(window))
	return c.(*rateCounter)
}

type rateRule struct {
	limit   int
	by      cel.Program // nil: the client
	inputs  inputs      // what by reads
	counter *rateCounter
}

func compileRate(s *Spec, file string) (*rateRule, error) {
	r := s.Rate
	if r.Limit < 1 {
		return nil, fmt.Errorf("%s: rate.limit must be at least 1", s.ID)
	}
	window := r.Window
	if window == 0 {
		window = time.Minute
	}
	if window < time.Second || window > maxRateWindow {
		return nil, fmt.Errorf("%s: rate.window must be between 1s and %s", s.ID, maxRateWindow)
	}
	out := &rateRule{limit: r.Limit, counter: counterFor(file, s, window)}
	if r.By != "" {
		ast, iss := env.Compile(r.By)
		if iss.Err() != nil {
			return nil, fmt.Errorf("%s: rate.by: %w", s.ID, iss.Err())
		}
		// A key is kept for as long as the table has room, a short one as
		// it is: of a body (a password in a sign-in form) that would be
		// more than the rules' alone.
		paths := readPaths(ast.NativeRep().Expr())
		if readsBodyText(paths) {
			return nil, fmt.Errorf("%s: rate.by cannot read body.text: its keys are kept", s.ID)
		}
		prg, err := env.Program(ast, cel.CostLimit(costLimit), cel.EvalOptions(cel.OptOptimize))
		if err != nil {
			return nil, fmt.Errorf("%s: rate.by: %w", s.ID, err)
		}
		out.by, out.inputs = prg, inputsOf(paths)
	}
	return out, nil
}

// clientKey is what a client's counts are kept under: an IPv6 client owns a
// whole /64, as in the tracker.
func clientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap(); a.Is6() {
		return onion.Prefix(a, 64).Addr().String() // a Tor circuit: its own
	}
	return a.String()
}

// over counts a request the condition held for and says it is one too many.
func (r *rateRule) over(req *engine.Request) (bool, error) {
	key := clientKey(req.ClientIP)
	if r.by != nil {
		out, _, err := r.by.Eval(r.inputs.vars(req))
		if err != nil {
			return false, err
		}
		key = fmt.Sprint(out.Value())
		// The table bounds how many keys, not how long: a client picks the path.
		if len(key) > 64 {
			sum := sha256.Sum256([]byte(key))
			key = string(sum[:16])
		}
	}
	now := req.Time
	if now.IsZero() {
		now = time.Now()
	}
	switch {
	case req.DryRun || req.Uncounted: // what an allow rule trusts counts toward no limit
		return r.counter.peek(key, now) > r.limit, nil
	case !req.CountOnce(rateKey{r.counter, key}): // judged again: the rate as it stands, with it
		return r.counter.peek(key, now)-1 > r.limit, nil
	}
	return r.counter.add(key, now) > r.limit, nil
}

// rateKey is what a request is counted in a rate under (CountOnce).
type rateKey struct {
	c   *rateCounter
	key string
}

// rateDef is a rate as it takes part in a rule's definition (Meta.Def).
func rateDef(r *Rate) string {
	if r == nil {
		return ""
	}
	return fmt.Sprintf("%d %s %s", r.Limit, r.Window, r.By)
}
