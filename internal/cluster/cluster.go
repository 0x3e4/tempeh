// Package cluster shares a worker's state with the other workers through
// Redis (or Valkey), so they can run on different hosts: counters, sets
// such as the bans, secrets, a list of the workers and a stream of
// decisions.
//
// Every worker keeps working from its own memory. Counters are exchanged
// once per sync interval, in one round trip; when Redis cannot be reached
// a worker goes on with what it has and catches up when it can.
package cluster

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/redis"
)

// Options configure a Cluster.
type Options struct {
	Redis  redis.Options
	Prefix string // in front of every key, so clusters can share a server
	Node   string // this worker's name
	Sync   time.Duration
	// Events is how many decisions the stream keeps (about).
	Events int
	// Version is the tempeh this worker runs, which its heartbeat names.
	Version string
}

// Cluster is this worker's connection to the others.
type Cluster struct {
	rdb      *redis.Client
	prefix   string
	node     string
	instance string // node and a random suffix: one per process
	every    time.Duration
	started  time.Time
	version  string
	log      *slog.Logger
	synced   atomic.Int64           // unix nanoseconds of the last round Redis took whole
	routing  atomic.Pointer[string] // what SetRouting said, for the heartbeat

	mu      sync.Mutex
	tables  []*table
	stale   [][]any            // HDELs of values that no longer count, sent next round
	secrets map[string]*secret // by key; put back if Redis loses them

	up     atomic.Bool
	events *Stream
	audit  *Stream // the audit records, about the last 50 000
	config *Stream // changes written into tempeh.yaml, the last 1000
}

// New connects to Redis. It does not fail when Redis is down: the worker
// starts on its own and Run keeps trying.
func New(opt Options, log *slog.Logger) (*Cluster, error) {
	if opt.Node == "" {
		return nil, errors.New("cluster.redis needs cluster.node")
	}
	rdb, err := redis.New(opt.Redis)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	prefix := opt.Prefix
	if prefix == "" {
		prefix = "tempeh"
	}
	c := &Cluster{rdb: rdb, prefix: prefix + ":", node: opt.Node, instance: opt.Node + "/" + hex.EncodeToString(b),
		every: opt.Sync, started: time.Now(), version: opt.Version, log: log, secrets: map[string]*secret{}}
	c.events = newStream(c, c.key("events"), opt.Events)
	c.audit = newStream(c, c.key("audit"), 50_000)
	c.config = newStream(c, c.key("config"), 1000)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ping(ctx); err != nil {
		if log != nil {
			log.Error("redis unreachable: this worker starts with its own state", "addr", rdb.Addr(), "err", err)
		}
	} else {
		c.up.Store(true)
	}
	return c, nil
}

// Node is this worker's name.
func (c *Cluster) Node() string { return c.node }

// Instance names this process: the node and a random suffix.
func (c *Cluster) Instance() string { return c.instance }

// Addr is the Redis server, for logs.
func (c *Cluster) Addr() string { return c.rdb.Addr() }

// Up reports whether the last exchange with Redis worked.
func (c *Cluster) Up() bool { return c.up.Load() }

// Every is how often the workers exchange counters and heartbeats
// (cluster.sync).
func (c *Cluster) Every() time.Duration { return c.every }

// Synced is when this worker last exchanged its heartbeat and counters
// with Redis whole; zero before the first time.
func (c *Cluster) Synced() time.Time {
	if n := c.synced.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

// Events is the stream of decisions.
func (c *Cluster) Events() *Stream { return c.events }

// Audit is the stream of the workers' audit records.
func (c *Cluster) Audit() *Stream { return c.audit }

// Config is the stream of the changes the workers write into their
// tempeh.yaml, which the others make in theirs.
func (c *Cluster) Config() *Stream { return c.config }

func (c *Cluster) key(name string) string { return c.prefix + name }

func (c *Cluster) ping(ctx context.Context) error {
	_, err := c.rdb.Do(ctx, "PING")
	return err
}

// check records whether Redis answered, and logs when that changes.
func (c *Cluster) check(err error) {
	if c.up.Swap(err == nil) == (err == nil) || c.log == nil {
		return
	}
	if err != nil {
		c.log.Error("redis unreachable: this worker goes on with its own state", "addr", c.rdb.Addr(), "err", err)
	} else {
		c.log.Info("redis connected", "addr", c.rdb.Addr())
	}
}

func (c *Cluster) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), max(c.every, time.Second))
}

// Run exchanges counters and announces this worker every sync interval,
// and writes queued decisions to the stream, until ctx ends.
func (c *Cluster) Run(ctx context.Context) {
	written := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		wg.Go(func() { c.audit.run(ctx) })
		wg.Go(func() { c.config.run(ctx) })
		c.events.run(ctx)
		wg.Wait()
		close(written)
	}()
	t := time.NewTicker(c.every)
	defer t.Stop()
	for {
		c.round(ctx)
		select {
		case <-ctx.Done():
			c.leave()
			<-written
			c.rdb.Close()
			return
		case <-t.C:
		}
	}
}

func (c *Cluster) round(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, max(c.every, time.Second))
	defer cancel()
	err := c.beat(ctx)
	if err == nil {
		err = c.exchange(ctx, time.Now())
	}
	if err == nil {
		c.synced.Store(time.Now().UnixNano())
	}
	if parent.Err() == nil {
		c.check(err)
	}
}

// Worker is a worker as the others see it.
type Worker struct {
	Node     string    `json:"node"`
	Instance string    `json:"instance"`
	Started  time.Time `json:"started"`
	Beat     time.Time `json:"beat"`
	// Version is the tempeh it runs; empty from one older than the field.
	Version string `json:"version,omitempty"`
	// Routing is a hash of the routes and backends it runs with (the
	// dashboard's editor shows on how many workers a change is in force);
	// empty from one older than the field.
	Routing string `json:"routing,omitempty"`
}

func (c *Cluster) beat(ctx context.Context) error {
	var routing string
	if p := c.routing.Load(); p != nil {
		routing = *p
	}
	w, _ := json.Marshal(Worker{Node: c.node, Instance: c.instance, Started: c.started, Beat: time.Now(), Version: c.version, Routing: routing})
	cmds := [][]any{{"HSET", c.key("workers"), c.node, w}}
	// A Redis that restarted without its data gets the secrets back
	// before a new worker makes up others; a worker that made up its own
	// while Redis was away takes the cluster's.
	c.mu.Lock()
	keys := make([]string, 0, len(c.secrets))
	for k, sc := range c.secrets {
		keys = append(keys, k)
		cmds = append(cmds, []any{"SET", k, sc.value, "NX"}, []any{"GET", k})
	}
	c.mu.Unlock()
	vs, err := c.rdb.Pipeline(ctx, cmds)
	if err != nil {
		return err
	}
	for i, k := range keys {
		if got := vs[2+2*i].String(); got != "" {
			c.adopt(k, got)
		}
	}
	return nil
}

// secret is a value every worker shares, and who to tell when it changes.
type secret struct {
	value string
	watch func(string)
}

// adopt makes value the secret key holds, telling its watcher.
func (c *Cluster) adopt(key, value string) {
	c.mu.Lock()
	sc := c.secrets[key]
	if sc == nil || sc.value == value {
		c.mu.Unlock()
		return
	}
	sc.value = value
	watch := sc.watch
	c.mu.Unlock()
	if c.log != nil {
		c.log.Info("secret taken from the cluster", "secret", strings.TrimPrefix(key, c.prefix+"secret:"))
	}
	if watch != nil {
		watch(value)
	}
}

// Watch calls fn when the secret name changes to the cluster's: when this
// worker started without Redis and made up its own.
func (c *Cluster) Watch(name string, fn func(string)) {
	key := c.key("secret:" + name)
	c.mu.Lock()
	defer c.mu.Unlock()
	if sc := c.secrets[key]; sc != nil {
		sc.watch = fn
	}
}

// leave tells the others this worker stopped, so they don't wait for its
// heartbeat to age.
func (c *Cluster) leave() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	w, _ := json.Marshal(Worker{Node: c.node, Instance: c.instance, Started: c.started, Version: c.version})
	_, _ = c.rdb.Do(ctx, "HSET", c.key("workers"), c.node, w)
}

// Alive is how long after its last heartbeat a worker counts as running.
func (c *Cluster) Alive() time.Duration { return 3*c.every + 2*time.Second }

// Workers lists the workers that announced themselves within the last day,
// this one first, and forgets older ones.
func (c *Cluster) Workers(ctx context.Context) ([]Worker, error) {
	v, err := c.rdb.Do(ctx, "HGETALL", c.key("workers"))
	if err != nil {
		return nil, err
	}
	var out []Worker
	var gone []any
	for node, data := range v.Map() {
		var w Worker
		if json.Unmarshal([]byte(data), &w) != nil || time.Since(w.Beat) > 24*time.Hour && time.Since(w.Started) > 24*time.Hour {
			gone = append(gone, node)
			continue
		}
		out = append(out, w)
	}
	if len(gone) > 0 {
		_, _ = c.rdb.Do(ctx, append([]any{"HDEL", c.key("workers")}, gone...)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Node == c.node) != (out[j].Node == c.node) {
			return out[i].Node == c.node
		}
		return out[i].Node < out[j].Node
	})
	return out, nil
}

// Secret returns the value every worker uses for name: the one in Redis,
// or else local's (a file on disk, or a new random one), stored for the
// others. Without Redis it is local's.
func (c *Cluster) Secret(name string, local func() (string, error)) (string, error) {
	ctx, cancel := c.ctx()
	defer cancel()
	key := c.key("secret:" + name)
	keep := func(s string) (string, error) {
		if s != "" {
			c.mu.Lock()
			c.secrets[key] = &secret{value: s}
			c.mu.Unlock()
		}
		return s, nil
	}
	v, err := c.rdb.Do(ctx, "GET", key)
	if err == nil && !v.IsNil() && v.String() != "" {
		return keep(v.String())
	}
	if err != nil {
		if c.log != nil {
			c.log.Warn("redis unreachable: using this worker's own copy until it answers", "secret", name, "err", err)
		}
		s, err := local()
		if err != nil {
			return s, err
		}
		return keep(s) // offered to Redis, or swapped for its, once it answers
	}
	s, err := local()
	if err != nil || s == "" {
		return s, err
	}
	vs, err := c.rdb.Pipeline(ctx, [][]any{{"SET", key, s, "NX"}, {"GET", key}})
	if err != nil {
		return keep(s)
	}
	if got := vs[1].String(); got != "" {
		return keep(got)
	}
	return keep(s)
}

// Lock takes the lock name for ttl unless another worker holds it. unlock
// releases it.
func (c *Cluster) Lock(ctx context.Context, name string, ttl time.Duration) (unlock func(), err error) {
	key := c.key("lock:" + name)
	v, err := c.rdb.Do(ctx, "SET", key, c.instance, "NX", "PX", ttl.Milliseconds())
	if err != nil {
		return nil, err
	}
	if v.IsNil() {
		return nil, ErrLocked
	}
	return func() {
		ctx, cancel := c.ctx()
		defer cancel()
		// Only if still ours, in one step: it may have expired and been
		// taken by another worker since.
		_, _ = c.rdb.Do(ctx, "EVAL", unlockScript, 1, key, c.instance)
	}, nil
}

const unlockScript = `if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) end return 0`

// Lead takes the lead name for ttl, or renews it when this worker has it
// already. It reports whether this worker leads then; an error says nothing
// about who does.
func (c *Cluster) Lead(ctx context.Context, name string, ttl time.Duration) (bool, error) {
	v, err := c.rdb.Do(ctx, "EVAL", leadScript, 1, c.key(name), c.instance, max(ttl.Milliseconds(), 1))
	if err != nil {
		return false, err
	}
	n, err := v.Int()
	return n == 1, err
}

const leadScript = `local who = redis.call("GET", KEYS[1])
if who and who ~= ARGV[1] then return 0 end
redis.call("SET", KEYS[1], ARGV[1], "PX", ARGV[2])
return 1`

// Unlead gives the lead name up, if this worker has it.
func (c *Cluster) Unlead(ctx context.Context, name string) error {
	_, err := c.rdb.Do(ctx, "EVAL", unlockScript, 1, c.key(name), c.instance)
	return err
}

// Claim records name until then, unless a worker did already: it reports
// whether this worker was first. For things that may happen once in the
// cluster, such as a signature's nonce.
func (c *Cluster) Claim(ctx context.Context, name string, until time.Time) (bool, error) {
	v, err := c.rdb.Do(ctx, "SET", c.key("claim:"+name), 1, "NX", "PXAT", until.UnixMilli())
	if err != nil {
		return false, err
	}
	return !v.IsNil(), nil
}

// ErrLocked is Lock's error when another worker holds the lock.
var ErrLocked = errors.New("held by another worker")

// Get returns the value of key name ("" if unset).
func (c *Cluster) Get(ctx context.Context, name string) (string, error) {
	v, err := c.rdb.Do(ctx, "GET", c.key(name))
	return v.String(), err
}

// Put sets key name to value.
func (c *Cluster) Put(ctx context.Context, name, value string) error {
	_, err := c.rdb.Do(ctx, "SET", c.key(name), value)
	return err
}

// PutFor sets key name to value for ttl.
func (c *Cluster) PutFor(ctx context.Context, name, value string, ttl time.Duration) error {
	_, err := c.rdb.Do(ctx, "SET", c.key(name), value, "PX", max(ttl.Milliseconds(), 1))
	return err
}

// PutNew sets key name to value for ttl unless it is set already, and
// returns what it holds then: value, or the one some worker set first
// (SET NX GET, Redis 7).
func (c *Cluster) PutNew(ctx context.Context, name, value string, ttl time.Duration) (string, error) {
	v, err := c.rdb.Do(ctx, "SET", c.key(name), value, "NX", "PX", max(ttl.Milliseconds(), 1), "GET")
	if err != nil {
		return "", err
	}
	if v.IsNil() {
		return value, nil
	}
	return v.String(), nil
}

// Incr adds one to the counter name and returns it; a new counter lives
// for ttl. For what all workers count together, such as a daily quota.
func (c *Cluster) Incr(ctx context.Context, name string, ttl time.Duration) (int64, error) {
	v, err := c.rdb.Do(ctx, "INCR", c.key(name))
	if err != nil {
		return 0, err
	}
	n, err := v.Int()
	if err == nil && n == 1 { // the first of it: it goes when ttl is over (Redis 6 has no PEXPIRE NX)
		_, err = c.rdb.Do(ctx, "PEXPIRE", c.key(name), max(ttl.Milliseconds(), 1))
	}
	return n, err
}

// Add adds n to the counter name and returns it; the counter goes ttl
// after its last change. For what every worker moves together, such as a
// queue's tickets.
func (c *Cluster) Add(ctx context.Context, name string, n int64, ttl time.Duration) (int64, error) {
	k := c.key(name)
	vs, err := c.rdb.Pipeline(ctx, [][]any{{"INCRBY", k, n}, {"PEXPIRE", k, max(ttl.Milliseconds(), 1)}})
	if err != nil {
		return 0, err
	}
	if err := vs[0].Err(); err != nil {
		return 0, err
	}
	return vs[0].Int()
}

// Mark sets members of the scored set name, in pairs (score, member, ...),
// and lets the set go ttl after its last change: who was seen when. A
// member's score never goes down (ZADD GT): seen later stays seen later.
func (c *Cluster) Mark(ctx context.Context, name string, ttl time.Duration, pairs ...any) error {
	if len(pairs) == 0 || len(pairs)%2 != 0 {
		return nil
	}
	k := c.key(name)
	vs, err := c.rdb.Pipeline(ctx, [][]any{append([]any{"ZADD", k, "GT"}, pairs...), {"PEXPIRE", k, max(ttl.Milliseconds(), 1)}})
	if err != nil {
		return err
	}
	return vs[0].Err()
}

// Marked counts the members of the scored set name scored since or later.
func (c *Cluster) Marked(ctx context.Context, name string, since float64) (int64, error) {
	v, err := c.rdb.Do(ctx, "ZCOUNT", c.key(name), strconv.FormatFloat(since, 'f', -1, 64), "+inf")
	if err != nil {
		return 0, err
	}
	return v.Int()
}

// Score is member's score in the scored set name; false if it is not in it.
func (c *Cluster) Score(ctx context.Context, name, member string) (float64, bool, error) {
	v, err := c.rdb.Do(ctx, "ZSCORE", c.key(name), member)
	if err != nil || v.IsNil() {
		return 0, false, err
	}
	f, err := strconv.ParseFloat(v.String(), 64)
	return f, err == nil, err
}

// Pick returns up to n distinct members of the scored set name, at
// random (ZRANDMEMBER).
func (c *Cluster) Pick(ctx context.Context, name string, n int64) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	v, err := c.rdb.Do(ctx, "ZRANDMEMBER", c.key(name), n)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(v.Array()))
	for _, e := range v.Array() {
		out = append(out, e.String())
	}
	return out, nil
}

// Drop removes members from the scored set name.
func (c *Cluster) Drop(ctx context.Context, name string, members ...string) error {
	if len(members) == 0 {
		return nil
	}
	args := []any{"ZREM", c.key(name)}
	for _, m := range members {
		args = append(args, m)
	}
	_, err := c.rdb.Do(ctx, args...)
	return err
}

// Unmark drops the members of the scored set name scored below below.
func (c *Cluster) Unmark(ctx context.Context, name string, below float64) error {
	_, err := c.rdb.Do(ctx, "ZREMRANGEBYSCORE", c.key(name), "-inf", "("+strconv.FormatFloat(below, 'f', -1, 64))
	return err
}

// Push puts value first in the list name, keeps its first keep entries
// and lets the list go ttl after its last push: the latest of something
// every worker adds to, such as the reports sent.
func (c *Cluster) Push(ctx context.Context, name, value string, keep int, ttl time.Duration) error {
	k := c.key(name)
	vs, err := c.rdb.Pipeline(ctx, [][]any{{"LPUSH", k, value}, {"LTRIM", k, 0, max(keep, 1) - 1}, {"PEXPIRE", k, max(ttl.Milliseconds(), 1)}})
	if err != nil {
		return err
	}
	for _, v := range vs {
		if err := v.Err(); err != nil {
			return err
		}
	}
	return nil
}

// List returns up to n entries of the list name, the latest first.
func (c *Cluster) List(ctx context.Context, name string, n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	v, err := c.rdb.Do(ctx, "LRANGE", c.key(name), 0, n-1)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(v.Array()))
	for _, e := range v.Array() {
		out = append(out, e.String())
	}
	return out, nil
}

// Delete removes key name.
func (c *Cluster) Delete(ctx context.Context, name string) error {
	_, err := c.rdb.Do(ctx, "DEL", c.key(name))
	return err
}

// Set is a hash every worker reads and writes, with a version that
// changes whenever a field is set or removed, so the others notice
// without reading it all.
type Set struct {
	c        *Cluster
	key, ver string
	timeout  time.Duration
}

// Set returns the set name.
func (c *Cluster) Set(name string) *Set {
	return &Set{c: c, key: c.key(name), ver: c.key(name + ":version"), timeout: max(c.every, time.Second)}
}

// Within returns s with a longer timeout, for a large set.
func (s *Set) Within(d time.Duration) *Set {
	t := *s
	t.timeout = d
	return &t
}

func (s *Set) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), s.timeout)
}

// Load returns the fields and the version they are at (or later).
func (s *Set) Load() (map[string]string, int64, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	// The version first: a change between the two is picked up next time.
	vs, err := s.c.rdb.Pipeline(ctx, [][]any{{"GET", s.ver}, {"HGETALL", s.key}})
	if err != nil {
		return nil, 0, err
	}
	for _, v := range vs {
		if err := v.Err(); err != nil {
			return nil, 0, err
		}
	}
	ver, _ := vs[0].Int()
	return vs[1].Map(), ver, nil
}

// Version is the set's version: 0 for a set never written.
func (s *Set) Version() (int64, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	v, err := s.c.rdb.Do(ctx, "GET", s.ver)
	if err != nil || v.IsNil() {
		return 0, err
	}
	return v.Int()
}

// Put sets fields (field, value, field, value, ...).
func (s *Set) Put(pairs ...string) error {
	if len(pairs) == 0 {
		return nil
	}
	args := []any{"HSET", s.key}
	for _, p := range pairs {
		args = append(args, p)
	}
	return s.write(args)
}

// Delete removes fields.
func (s *Set) Delete(fields ...string) error {
	if len(fields) == 0 {
		return nil
	}
	args := []any{"HDEL", s.key}
	for _, f := range fields {
		args = append(args, f)
	}
	return s.write(args)
}

// DeleteIf removes each field (field, value, field, value, ...) that still
// holds its value, in one step: another worker may have set it again
// since it was read (an address escalated again just after its old entry
// expired). The version changes once, if any field was removed.
func (s *Set) DeleteIf(pairs ...string) error {
	if len(pairs) < 2 {
		return nil
	}
	ctx, cancel := s.ctx()
	defer cancel()
	args := []any{"EVAL", deleteIfScript, 2, s.key, s.ver, versionBase()}
	for _, p := range pairs[:len(pairs)/2*2] {
		args = append(args, p)
	}
	_, err := s.c.rdb.Do(ctx, args...)
	return err
}

// deleteIfScript is DeleteIf, with the version written as write does.
const deleteIfScript = `local n = 0
for i = 2, #ARGV - 1, 2 do
  if redis.call("HGET", KEYS[1], ARGV[i]) == ARGV[i + 1] then
    n = n + redis.call("HDEL", KEYS[1], ARGV[i])
  end
end
if n > 0 then
  redis.call("SET", KEYS[2], ARGV[1], "NX")
  redis.call("INCR", KEYS[2])
end
return n`

func (s *Set) write(cmd []any) error {
	ctx, cancel := s.ctx()
	defer cancel()
	vs, err := s.c.rdb.Pipeline(ctx, [][]any{cmd, newVersion(s.ver), {"INCR", s.ver}})
	if err != nil {
		return err
	}
	return errors.Join(vs[0].Err(), vs[1].Err(), vs[2].Err())
}

// newVersion starts a set's version, where there is none (the first write,
// or the first after Redis lost its data), at a random number rather than
// 0. Workers reload a set when its version is not the one they read last:
// counting up from 0 again after a loss, it could reach a worker's old
// version exactly, and that worker would miss the change. 0 still means a
// set never written.
func newVersion(key string) []any {
	return []any{"SET", key, versionBase(), "NX"}
}

// versionBase is a random first version, above 2^40.
func versionBase() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return strconv.FormatUint(1<<40+binary.BigEndian.Uint64(b[:])%(1<<61), 10)
}

// IncrBy adds n to an integer field without changing the version
// (counters such as ban hits).
func (s *Set) IncrBy(field string, n int64) error {
	ctx, cancel := s.ctx()
	defer cancel()
	_, err := s.c.rdb.Do(ctx, "HINCRBY", s.key, field, n)
	return err
}

// Replace makes fields the whole set, in one step for the readers.
func (s *Set) Replace(fields map[string]string) error {
	ctx, cancel := s.ctx()
	defer cancel()
	tmp := s.key + ":new:" + s.c.instance
	cmds := [][]any{{"DEL", tmp}}
	args := []any{"HSET", tmp}
	n := 0
	for k, v := range fields {
		args = append(args, k, v)
		if n++; n == 512 {
			cmds = append(cmds, args)
			args, n = []any{"HSET", tmp}, 0
		}
	}
	if n > 0 {
		cmds = append(cmds, args)
	}
	if len(fields) > 0 {
		cmds = append(cmds, []any{"RENAME", tmp, s.key})
	} else {
		cmds = append(cmds, []any{"DEL", s.key})
	}
	cmds = append(cmds, newVersion(s.ver), []any{"INCR", s.ver})
	vs, err := s.c.rdb.Pipeline(ctx, cmds)
	if err != nil {
		return err
	}
	for _, v := range vs {
		if err := v.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Stats are numbers for /metrics.
type Stats struct {
	Up            bool
	EventsQueued  int
	EventsDropped uint64
}

// Stats reports the connection and the stream's queue.
func (c *Cluster) Stats() Stats {
	return Stats{Up: c.up.Load(), EventsQueued: len(c.events.queue), EventsDropped: c.events.dropped.Load()}
}

// SetRouting says what routes and backends this worker runs with (a hash),
// for its next heartbeats.
func (c *Cluster) SetRouting(hash string) {
	if c != nil {
		c.routing.Store(&hash)
	}
}
