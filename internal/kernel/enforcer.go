package kernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// Enforcer follows tempeh's blocklist (GET /v1/blocklist, long-polled) and
// applies it with nft.
type Enforcer struct {
	Opt    Options
	URL    string // tempeh admin API base URL; several workers: comma-separated
	Token  string // read token is enough
	NFT    string // nft binary
	DryRun bool   // print scripts instead of applying them
	Keep   bool   // leave the table in place on shutdown
	Log    *slog.Logger

	// MinInterval coalesces bursts of changes; Resync re-checks even
	// without changes so timeouts of long-lived entries are refreshed;
	// FullEvery rebuilds the table from scratch to heal any drift.
	MinInterval time.Duration
	Resync      time.Duration
	FullEvery   time.Duration

	apply    func(ctx context.Context, script string) error
	client   *http.Client
	applied  Applied
	lastFull time.Time
	lastCost time.Duration // how long the last nft apply took
}

// pace is the minimum time between applies: MinInterval, or three times
// what the last apply cost. nft reads the whole set on every command, so
// with a large list even a one-element change takes a noticeable fraction
// of a second; pacing keeps nft at no more than about a third of one core
// however fast the list churns (all changes since the last apply go into
// the next transaction).
func (e *Enforcer) pace() time.Duration {
	return max(e.MinInterval, 3*e.lastCost)
}

type blocklist struct {
	Version uint64 `json:"version"`
	Entries []struct {
		Prefix  netip.Prefix `json:"prefix"`
		Expires time.Time    `json:"expires"`
	} `json:"entries"`
}

func (e *Enforcer) init() {
	if e.NFT == "" {
		e.NFT = "nft"
	}
	if e.MinInterval == 0 {
		e.MinInterval = time.Second
	}
	if e.Resync == 0 {
		e.Resync = time.Minute
	}
	if e.FullEvery == 0 {
		e.FullEvery = 30 * time.Minute
	}
	if e.apply == nil {
		e.apply = e.runNFT
	}
	if e.client == nil {
		e.client = &http.Client{Timeout: 70 * time.Second}
	}
}

func (e *Enforcer) runNFT(ctx context.Context, script string) error {
	if e.DryRun {
		fmt.Print(script)
		return nil
	}
	cmd := exec.CommandContext(ctx, e.NFT, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (e *Enforcer) fetch(ctx context.Context, base string, since uint64, wait time.Duration) (*blocklist, error) {
	u := fmt.Sprintf("%s/v1/blocklist?since=%d&wait=%ds", strings.TrimRight(base, "/"), since, int(wait/time.Second))
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.Token)
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /v1/blocklist: HTTP %d", resp.StatusCode)
	}
	var bl blocklist
	if err := json.NewDecoder(resp.Body).Decode(&bl); err != nil {
		return nil, err
	}
	return &bl, nil
}

// sync applies one blocklist: either rebuilding the table (full) or only
// the element changes since the last apply.
func (e *Enforcer) sync(ctx context.Context, entries []Entry, sources int, full bool) error {
	now := time.Now()
	full = full || e.applied == nil || now.Sub(e.lastFull) > e.FullEvery
	var script string
	var next Applied
	var skipped []string
	if full {
		script, next, skipped = e.Opt.FullScript(entries, now)
	} else {
		script, next, skipped = e.Opt.Update(e.applied, entries, now)
	}
	for _, s := range skipped {
		e.Log.Warn("not blocking", "entry", s)
	}
	if script != "" {
		start := time.Now()
		err := e.apply(ctx, script)
		e.lastCost = time.Since(start)
		if err != nil {
			return err
		}
	}
	e.applied = next
	if full {
		e.lastFull = now
	}
	e.Log.Info("blocklist applied", "workers", sources, "entries", len(next), "skipped", len(skipped),
		"full", full, "changed", strings.Count(script, "\n"))
	return nil
}

// staleAfter is how long the list of a worker that cannot be reached
// still counts. A worker being replaced is back long before; one that was
// removed for good no longer keeps its entries alive.
const staleAfter = 2 * time.Minute

// source is the blocklist of one tempeh worker.
type source struct {
	url     string
	version uint64
	entries []Entry
	at      time.Time // last successful fetch
}

// poll follows one worker's blocklist with long polls and signals changed
// whenever it differs from the last one seen.
func (e *Enforcer) poll(ctx context.Context, s *source, mu *sync.Mutex, changed chan<- struct{}) {
	backoff := time.Second
	var since uint64
	for ctx.Err() == nil {
		bl, err := e.fetch(ctx, s.url, since, 30*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			e.Log.Warn("cannot fetch blocklist, retrying", "url", s.url, "err", err, "in", backoff)
			sleep(ctx, backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		entries := make([]Entry, len(bl.Entries))
		for i, x := range bl.Entries {
			entries[i] = Entry{x.Prefix, x.Expires}
		}
		mu.Lock()
		// A restarted worker starts counting versions again: any
		// difference is a change.
		fresh := s.at.IsZero() || bl.Version != s.version
		s.version, s.entries, s.at = bl.Version, entries, time.Now()
		mu.Unlock()
		since = bl.Version
		if fresh {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	}
}

// merge unites the lists of the workers heard from recently: a range is
// blocked if any worker blocks it, until the latest expiry. live is false
// when no worker could be reached for a while; the kernel is then left as
// it is.
func merge(sources []*source, mu *sync.Mutex, now time.Time) (entries []Entry, live int) {
	mu.Lock()
	defer mu.Unlock()
	byPrefix := map[netip.Prefix]time.Time{}
	for _, s := range sources {
		if s.at.IsZero() || now.Sub(s.at) > staleAfter {
			continue
		}
		live++
		for _, x := range s.entries {
			old, seen := byPrefix[x.Prefix]
			switch {
			case !seen, !old.IsZero() && (x.Expires.IsZero() || x.Expires.After(old)):
				byPrefix[x.Prefix] = x.Expires // zero: until removed, the longest
			}
		}
	}
	for p, exp := range byPrefix {
		entries = append(entries, Entry{p, exp})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Prefix.String() < entries[j].Prefix.String() })
	return entries, live
}

// Run follows the blocklists until ctx is cancelled. Network or API errors
// are retried; blocks already in the kernel keep running on their own
// timeouts in the meantime.
func (e *Enforcer) Run(ctx context.Context) error {
	e.init()
	if err := e.Opt.Validate(); err != nil {
		return err
	}
	var sources []*source
	for _, u := range strings.Split(e.URL, ",") {
		if u = strings.TrimSpace(u); u != "" {
			sources = append(sources, &source{url: u})
		}
	}
	if len(sources) == 0 {
		return fmt.Errorf("no admin API URL")
	}
	var mu sync.Mutex
	changed := make(chan struct{}, 1)
	for _, s := range sources {
		go e.poll(ctx, s, &mu, changed)
	}
	resync := time.NewTicker(e.Resync)
	defer resync.Stop()

	var last time.Time
	applied, needFull := false, true
	backoff := time.Second
	defer func() {
		if applied && !e.Keep {
			// Leaving drops behind after stopping would surprise people.
			if err := e.apply(context.Background(), e.Opt.DeleteScript()); err != nil {
				e.Log.Error("removing nft table", "err", err)
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-resync.C:
			if !applied {
				continue
			}
		}
		if d := e.pace() - time.Since(last); applied && d > 0 {
			// Coalesce bursts, then apply the newest lists.
			sleep(ctx, d)
			select {
			case <-changed:
			default:
			}
		}
		entries, live := merge(sources, &mu, time.Now())
		if live == 0 {
			continue
		}
		if err := e.sync(ctx, entries, live, needFull); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// The table may have been changed or removed behind our back:
			// rebuild it completely next time.
			e.Log.Error("applying blocklist", "err", err)
			needFull = true
			sleep(ctx, backoff)
			backoff = min(backoff*2, 30*time.Second)
			select {
			case changed <- struct{}{}: // try again
			default:
			}
			continue
		}
		applied, needFull, last, backoff = true, false, time.Now(), time.Second
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
