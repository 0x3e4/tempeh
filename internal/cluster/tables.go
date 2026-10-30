package cluster

import (
	"context"
	"encoding/binary"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/redis"
)

// A Table is a set of counters each worker keeps in memory, such as the
// per-client counters: every sync interval it hands over what it changed,
// and gets back what the other workers hold for the same keys.
//
// In Redis each key is a hash with a field per worker process. A worker
// only ever overwrites its own field, so a repeated write does no harm and
// a worker that restarts adds a new field instead of wiping the old one.
type Table interface {
	// Export returns the entries changed since the last call, with this
	// worker's whole state of each.
	Export(now time.Time) []Entry
	// Import hands over the other workers' states of key (as their Export
	// encoded them) and the latest reset of it (unix nanos, 0: none).
	Import(key string, others [][]byte, reset int64, now time.Time)
}

// Entry is this worker's state of one key.
type Entry struct {
	Key   string
	Value []byte    // nil: nothing to share, only Reset
	Until time.Time // when the value stops counting
	// Reset clears the key on every worker: values from before it no
	// longer count (an operator forgiving a client). Unix nanos.
	Reset int64
}

// The field that holds a key's reset time.
const resetField = "!reset"

type table struct {
	name string
	t    Table
	// mirror: also import keys only other workers changed, so this
	// worker can list them (swarms).
	mirror   bool
	lastPoll time.Time
}

// Share exchanges t's entries under name every sync interval. With mirror,
// keys the other workers changed are imported too, not only the ones this
// worker changed.
func (c *Cluster) Share(name string, t Table, mirror bool) {
	c.mu.Lock()
	c.tables = append(c.tables, &table{name: name, t: t, mirror: mirror})
	c.mu.Unlock()
}

// batch bounds the commands of one pipeline.
const batch = 256

func (c *Cluster) exchange(ctx context.Context, now time.Time) error {
	c.mu.Lock()
	tables := append([]*table(nil), c.tables...)
	stale := c.stale
	c.stale = nil
	c.mu.Unlock()
	if len(stale) > 0 {
		if _, err := c.rdb.Pipeline(ctx, stale); err != nil {
			return err
		}
	}
	for _, tb := range tables {
		if err := c.exchangeTable(ctx, tb, now); err != nil {
			return err
		}
	}
	return nil
}

func (c *Cluster) tableKey(tb *table, key string) string { return c.prefix + tb.name + ":" + key }

func (c *Cluster) exchangeTable(ctx context.Context, tb *table, now time.Time) error {
	entries := tb.t.Export(now)
	done := make(map[string]bool, len(entries))
	recent := c.prefix + tb.name + ":recent"
	for len(entries) > 0 {
		n := min(len(entries), batch)
		part := entries[:n]
		entries = entries[n:]
		var cmds [][]any
		reads := make([]int, len(part)) // index of each HGETALL
		for i, e := range part {
			k := c.tableKey(tb, e.Key)
			done[e.Key] = true
			ttl := e.Until.Sub(now)
			if e.Value != nil {
				v := make([]byte, 8+len(e.Value))
				binary.BigEndian.PutUint64(v, uint64(e.Until.UnixNano()))
				copy(v[8:], e.Value)
				cmds = append(cmds, []any{"HSET", k, c.instance, v})
			}
			if e.Reset != 0 {
				cmds = append(cmds, []any{"HSET", k, resetField, e.Reset})
				ttl = max(ttl, time.Hour)
			}
			// The longest any worker needs: NX for a new key, GT to extend.
			ms := max(ttl.Milliseconds(), 1000)
			cmds = append(cmds, []any{"PEXPIRE", k, ms, "NX"}, []any{"PEXPIRE", k, ms, "GT"})
			if tb.mirror {
				cmds = append(cmds, []any{"ZADD", recent, now.UnixMilli(), e.Key})
			}
			reads[i] = len(cmds)
			cmds = append(cmds, []any{"HGETALL", k})
		}
		vs, err := c.rdb.Pipeline(ctx, cmds)
		if err != nil {
			return err
		}
		for i, e := range part {
			c.importKey(tb, e.Key, vs[reads[i]], now)
		}
	}
	if !tb.mirror {
		return nil
	}
	return c.mirror(ctx, tb, recent, done, now)
}

// mirror imports the keys other workers changed since the last poll.
func (c *Cluster) mirror(ctx context.Context, tb *table, recent string, done map[string]bool, now time.Time) error {
	// Overlap the last poll: the workers' clocks differ a little, and
	// importing a key twice changes nothing.
	since := tb.lastPoll.Add(-2*c.every - time.Second)
	vs, err := c.rdb.Pipeline(ctx, [][]any{
		{"ZREMRANGEBYSCORE", recent, "-inf", now.Add(-5 * time.Minute).UnixMilli()},
		{"ZRANGEBYSCORE", recent, since.UnixMilli(), "+inf", "LIMIT", 0, 10000},
	})
	if err != nil {
		return err
	}
	var keys []string
	for _, v := range vs[1].Array() {
		if k := v.String(); !done[k] {
			keys = append(keys, k)
		}
	}
	for len(keys) > 0 {
		n := min(len(keys), batch)
		part := keys[:n]
		keys = keys[n:]
		cmds := make([][]any, len(part))
		for i, k := range part {
			cmds[i] = []any{"HGETALL", c.tableKey(tb, k)}
		}
		vs, err := c.rdb.Pipeline(ctx, cmds)
		if err != nil {
			return err
		}
		for i, k := range part {
			c.importKey(tb, k, vs[i], now)
		}
	}
	tb.lastPoll = now
	return nil
}

// importKey hands the other workers' live values of key to the table and
// queues the ones that stopped counting for removal.
func (c *Cluster) importKey(tb *table, key string, v redis.Value, now time.Time) {
	if v.Err() != nil {
		return
	}
	var others [][]byte
	var reset int64
	var stale []any
	for field, val := range v.Map() {
		switch {
		case field == resetField:
			reset, _ = strconv.ParseInt(val, 10, 64)
		case field == c.instance:
		case len(val) < 8 || int64(binary.BigEndian.Uint64([]byte(val))) < now.UnixNano():
			stale = append(stale, field)
		default:
			others = append(others, []byte(val[8:]))
		}
	}
	if len(stale) > 0 {
		c.mu.Lock()
		c.stale = append(c.stale, append([]any{"HDEL", c.tableKey(tb, key)}, stale...))
		c.mu.Unlock()
	}
	tb.t.Import(key, others, reset, now)
}

// Fetch imports key of the table name right away (for an operator looking
// at one client, not for every request).
func (c *Cluster) Fetch(ctx context.Context, name, key string) error {
	c.mu.Lock()
	var tb *table
	for _, t := range c.tables {
		if t.name == name {
			tb = t
		}
	}
	c.mu.Unlock()
	if tb == nil {
		return nil
	}
	v, err := c.rdb.Do(ctx, "HGETALL", c.tableKey(tb, key))
	if err != nil {
		return err
	}
	c.importKey(tb, key, v, time.Now())
	return nil
}
