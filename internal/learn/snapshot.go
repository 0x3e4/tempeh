package learn

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
)

// What tempeh learned outlives a restart: the known values and the routes
// with series, kept as gzipped JSON in a file next to the stats or, with a
// cluster, in Redis. Every worker learns from every worker's decisions, so
// any of them may write it. The minutes are not kept: a restart replays the
// recent decisions, which brings them back.

type keptHost struct {
	Routes map[string]*seen            `json:"routes,omitempty"`
	Dims   map[string]map[string]*seen `json:"dims,omitempty"`
	Series []string                    `json:"series,omitempty"`
}

type kept struct {
	Version int                 `json:"v"`
	Hosts   map[string]keptHost `json:"hosts"`
}

// maxKept bounds what a snapshot may hold when read back: a few MB of
// JSON for the bounds of Config, much more only if it was not ours.
const maxKept = 64 << 20

// Snapshot is what the learner knows, to keep.
func (l *Learner) Snapshot() ([]byte, error) {
	l.mu.Lock()
	k := kept{Version: 1, Hosts: make(map[string]keptHost, len(l.hosts))}
	for name, hs := range l.hosts {
		kh := keptHost{Routes: copySeen(hs.routes.m), Dims: map[string]map[string]*seen{}}
		for d, dim := range Dims {
			if len(hs.dims[d].m) > 0 {
				kh.Dims[dim] = copySeen(hs.dims[d].m)
			}
		}
		for r := range hs.series {
			kh.Series = append(kh.Series, r)
		}
		k.Hosts[name] = kh
	}
	l.mu.Unlock()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if err := json.NewEncoder(zw).Encode(k); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func copySeen(m map[string]*seen) map[string]*seen {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]*seen, len(m))
	for k, s := range m {
		c := *s
		out[k] = &c
	}
	return out
}

// Restore merges a snapshot into what the learner knows: a value's earliest
// first and latest last hour, and the more hours. The bounds of Config
// hold; a snapshot that does not read is an error and changes nothing.
func (l *Learner) Restore(data []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("learned snapshot: %w", err)
	}
	var k kept
	if err := json.NewDecoder(io.LimitReader(zr, maxKept)).Decode(&k); err != nil {
		return fmt.Errorf("learned snapshot: %w", err)
	}
	if k.Version != 1 {
		return fmt.Errorf("learned snapshot: version %d", k.Version)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, kh := range k.Hosts {
		hs := l.host(name)
		if hs == nil {
			continue
		}
		merge(&hs.routes, kh.Routes, l.cfg.MaxRoutes*4)
		for d, dim := range Dims {
			merge(&hs.dims[d], kh.Dims[dim], l.cfg.Known)
		}
		for _, r := range kh.Series {
			hs.promote(r, l.cfg.MaxRoutes)
		}
	}
	return nil
}

func merge(vs *values, m map[string]*seen, limit int) {
	for v, s := range m {
		if s == nil || v == "" {
			continue
		}
		if cur, ok := vs.m[v]; ok {
			cur.First = min(cur.First, s.First)
			cur.Last = max(cur.Last, s.Last)
			cur.Hours = max(cur.Hours, s.Hours)
			continue
		}
		if len(vs.m) >= limit {
			continue // full: what this worker saw itself stays
		}
		if vs.m == nil {
			vs.m = map[string]*seen{}
		}
		c := *s
		vs.m[v] = &c
	}
}
