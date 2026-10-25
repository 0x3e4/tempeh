package notify

import (
	"context"
	"fmt"
	"time"
)

// attackState follows the blocked-requests rate minute by minute.
type attackState struct {
	threshold int
	active    bool
	start     time.Time
	peak      uint64
	total     uint64
	quiet     int // consecutive quiet minutes while active
}

const quietToEnd = 5

// step feeds one minute's count of blocked requests and returns an event
// when an attack starts or ends.
func (a *attackState) step(now time.Time, perMin uint64, summary func() []string) *Event {
	th := uint64(a.threshold)
	switch {
	case !a.active && perMin > th:
		a.active, a.start, a.peak, a.total, a.quiet = true, now, perMin, perMin, 0
		lines := []string{fmt.Sprintf("%d requests blocked in the last minute (threshold %d)", perMin, th)}
		return &Event{Kind: AttackStart, Severity: Warning, Title: "attack started",
			Lines: append(lines, summary()...)}
	case a.active:
		a.total += perMin
		a.peak = max(a.peak, perMin)
		if perMin > th/2 {
			a.quiet = 0
			return nil
		}
		if a.quiet++; a.quiet < quietToEnd {
			return nil
		}
		a.active = false
		return &Event{Kind: AttackEnd, Severity: Success, Title: "attack ended", Lines: []string{
			fmt.Sprintf("lasted %s, peak %d blocked/min, %d blocked in total",
				now.Sub(a.start).Round(time.Minute), a.peak, a.total),
		}}
	}
	return nil
}

// WatchAttacks samples blocked(), a cumulative counter, once a minute and
// reports attacks starting and ending. summary adds context (top clients
// and rules) to the start message.
func (n *Notifier) WatchAttacks(ctx context.Context, blocked func() uint64, summary func() []string) {
	if !n.Enabled(AttackStart) || n.opt.AttackBlocksPerMin <= 0 {
		return
	}
	st := &attackState{threshold: n.opt.AttackBlocksPerMin}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	last := blocked()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cur := blocked()
			if ev := st.step(now, cur-last, summary); ev != nil {
				n.Notify(*ev)
			}
			last = cur
		}
	}
}
