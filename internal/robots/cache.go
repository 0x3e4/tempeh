package robots

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

// Cache keeps the robots.txt of each host, fetched from the upstream the
// first time a bot asks for the host and again after TTL. It never blocks
// a request: until a host's file is in, its answers are unknown.
type Cache struct {
	ttl      time.Duration
	max      int
	fetch    func(ctx context.Context, host string) (*File, error)
	now      func() time.Time
	inflight chan struct{} // fetches at a time

	mu    sync.Mutex
	hosts map[string]*entry
	gen   uint64 // Reset counts up: a fetch begun before it is not kept
}

type entry struct {
	file    *File // nil: no usable file (unknown)
	until   time.Time
	loading bool
	used    time.Time
}

// Reset drops every host's file: each is fetched again when a bot next
// asks for it. A fetch under way is not kept.
func (c *Cache) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	clear(c.hosts)
}

// NewCache fetches robots.txt with fetch, for up to max hosts.
func NewCache(ttl time.Duration, max int, fetch func(ctx context.Context, host string) (*File, error)) *Cache {
	return &Cache{ttl: ttl, max: max, fetch: fetch, now: time.Now, inflight: make(chan struct{}, 4), hosts: map[string]*entry{}}
}

// Check answers "allow", "disallow" or "" (not known yet) for the bot's
// token and the URI on host.
func (c *Cache) Check(host, token, uri string) string {
	now := c.now()
	c.mu.Lock()
	e := c.hosts[host]
	if e == nil {
		if len(c.hosts) >= c.max {
			c.evict()
		}
		e = &entry{}
		c.hosts[host] = e
	}
	e.used = now
	if !e.loading && now.After(e.until) {
		select {
		case c.inflight <- struct{}{}:
			e.loading = true
			go c.load(host, c.gen)
		default: // busy: ask again with the next request
		}
	}
	f := e.file
	c.mu.Unlock()
	switch {
	case f == nil:
		return ""
	case f.Allowed(token, uri):
		return "allow"
	}
	return "disallow"
}

// evict drops the least recently used host; caller holds mu.
func (c *Cache) evict() {
	var oldest string
	var t time.Time
	for h, e := range c.hosts {
		if !e.loading && (oldest == "" || e.used.Before(t)) {
			oldest, t = h, e.used
		}
	}
	delete(c.hosts, oldest)
}

func (c *Cache) load(host string, gen uint64) {
	defer func() { <-c.inflight }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f, err := c.fetch(ctx, host)
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.hosts[host]
	if e == nil || gen != c.gen {
		return // dropped, or Reset since: what it read may be stale
	}
	e.loading = false
	e.until = c.now().Add(c.ttl)
	if err == nil {
		e.file = f
	}
	// On an error the previous file (if any) stays until the next try.
}

// Fetcher fetches robots.txt for a host from the upstream, the way a
// crawler would see it. Per RFC 9309, a 4xx means no rules (an empty file);
// a 5xx, a redirect or a network error leaves the host unknown, so tempeh
// never blocks because of its own failure to read the file.
func Fetcher(client *http.Client, upstream string) func(ctx context.Context, host string) (*File, error) {
	return func(ctx context.Context, host string) (*File, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", upstream+"/robots.txt", nil)
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("User-Agent", "tempeh robots.txt check")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			data, err := io.ReadAll(io.LimitReader(resp.Body, MaxSize))
			if err != nil {
				return nil, err
			}
			return Parse(data), nil
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			return &File{}, nil
		}
		return nil, &statusError{resp.StatusCode}
	}
}

type statusError struct{ code int }

func (e *statusError) Error() string { return "robots.txt: HTTP " + http.StatusText(e.code) }
