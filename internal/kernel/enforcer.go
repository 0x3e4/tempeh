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
	"strings"
	"time"
)

// Enforcer follows tempeh's blocklist (GET /v1/blocklist, long-polled) and
// applies it with nft.
type Enforcer struct {
	Opt    Options
	URL    string // tempeh admin API base URL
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

func (e *Enforcer) fetch(ctx context.Context, since uint64, wait time.Duration) (*blocklist, error) {
	u := fmt.Sprintf("%s/v1/blocklist?since=%d&wait=%ds", strings.TrimRight(e.URL, "/"), since, int(wait/time.Second))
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
func (e *Enforcer) sync(ctx context.Context, bl *blocklist, full bool) error {
	entries := make([]Entry, len(bl.Entries))
	for i, x := range bl.Entries {
		entries[i] = Entry{x.Prefix, x.Expires}
	}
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
	e.Log.Info("blocklist applied", "version", bl.Version, "entries", len(next), "skipped", len(skipped),
		"full", full, "changed", strings.Count(script, "\n"))
	return nil
}

// Run follows the blocklist until ctx is cancelled. Network or API errors
// are retried; blocks already in the kernel keep running on their own
// timeouts in the meantime.
func (e *Enforcer) Run(ctx context.Context) error {
	e.init()
	if err := e.Opt.Validate(); err != nil {
		return err
	}
	var version uint64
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
	for ctx.Err() == nil {
		wait := 30 * time.Second
		if applied {
			wait = min(wait, max(e.Resync-time.Since(last), time.Second))
		}
		bl, err := e.fetch(ctx, version, wait)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			e.Log.Warn("cannot fetch blocklist, retrying", "err", err, "in", backoff)
			sleep(ctx, backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		if !needFull && bl.Version == version && time.Since(last) < e.Resync {
			continue
		}
		if d := e.pace() - time.Since(last); applied && d > 0 {
			// Coalesce bursts, then apply the newest list.
			sleep(ctx, d)
			if fresh, err := e.fetch(ctx, 0, 0); err == nil {
				bl = fresh
			}
		}
		if err := e.sync(ctx, bl, needFull); err != nil {
			// The table may have been changed or removed behind our back:
			// rebuild it completely next time.
			e.Log.Error("applying blocklist", "err", err)
			needFull = true
			sleep(ctx, backoff)
			continue
		}
		applied, needFull, version, last = true, false, bl.Version, time.Now()
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
