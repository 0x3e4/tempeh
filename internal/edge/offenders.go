package edge

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// banOffender bans a client whose reputation reached
// state.offender_bans.penalty: for first, twice as long for every ban in a
// row before it, up to max. A ban earns no penalty, so the next one comes
// only when the client misbehaves again after this one; one that keeps
// clear of trouble for forget after its last ban starts over. It holds in
// tempeh itself, behind a CDN too, and reaches the kernel through
// kernel.include_bans. Private ranges (kernel.never_escalate), trusted
// proxies and verified crawlers are never banned: one of them would take
// everyone behind it along.
func (s *Server) banOffender(client netip.Addr, reputation float64, req *engine.Request, d *engine.Decision) {
	ob := s.cfg.State.OffenderBans
	// Nor is a Tor circuit (MayEscalate says no): its own reputation blocks
	// it while it lasts, a new circuit costs nothing, and bans of circuits
	// would let anyone fill the ban list, which every request goes through.
	if s.Offenders == nil || s.Bans == nil || ob.Penalty <= 0 || reputation < ob.Penalty || !client.IsValid() || client.IsLoopback() ||
		!s.cfg.MayEscalate(client) || s.trustedAddr(client) || req.Client.BotVerified ||
		!s.cfg.MayEscalateRange(state.OffenderKey(client)) { // nor one whose /64 holds such a range
		return
	}
	if s.Bans.Find(state.Identity{Addr: client}) != nil {
		return // banned already: by an operator, or by another worker a moment ago
	}
	// Within bounds: per_minute new bans here, max_active in effect. The
	// minute's budget is spent first, so counting the bans in effect
	// happens at most per_minute times a minute however many clients ask.
	if !s.banBudget.take(time.Now(), ob.PerMinute) {
		s.offenderSkipped("per_minute", ob.PerMinute)
		return
	}
	if s.Bans.CountActive(state.OffenderReason) >= ob.MaxActive {
		s.offenderSkipped("max_active", ob.MaxActive)
		return
	}
	p := state.OffenderKey(client)
	before := s.Offenders.Count(p)
	ttl := offenderTTL(ob.First, ob.Max, before)
	kind, value := "cidr", p.String()
	if p.Bits() == p.Addr().BitLen() {
		kind, value = "ip", p.Addr().String()
	}
	reason := fmt.Sprintf(state.OffenderReason+"ban %d in a row, reputation %.0f >= %.0f", before+1, reputation, ob.Penalty)
	ban, err := s.Bans.AddFrom(kind, value, reason, req.Client.Country, ttl)
	if err != nil {
		s.log.Warn("repeat offender not banned", "client", s.shown(value), "err", err)
		return
	}
	if err := s.Offenders.Record(p, before+1, ban.Expires); err != nil {
		s.log.Warn("repeat offender not remembered: the next ban will not be longer", "client", s.shown(value), "err", err)
	}
	d.Matches = append(d.Matches, engine.Match{Rule: "state.offender_ban", Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionBlock,
		Title: fmt.Sprintf("banned for %s: ban %d in a row (reputation %.0f >= %.0f)", ttl, before+1, reputation, ob.Penalty),
		Phase: engine.PhaseResponse.String()})
	s.log.Info("repeat offender banned", logship.StreamKey, logship.StreamAudit,
		"client", s.shown(value), "ban", ban.ID, "for", ttl.String(), "in_a_row", before+1, "reputation", reputation, "request_id", req.ID)
	if s.Notifier.Enabled(notify.Escalation) {
		lines := []string{
			fmt.Sprintf("ban %d in a row, for %s (reputation %.0f, threshold %.0f)", before+1, ttl, reputation, ob.Penalty),
			"last request: " + notify.Path(req.Method, 10) + " " + notify.Path(engine.NormalizePath(req.Path), 100),
			"details: tempeh ctl why " + req.ID,
		}
		s.Notifier.Notify(notify.Event{Kind: notify.Escalation, Severity: notify.Warning,
			Title: "ban " + s.shown(value) + " for " + ttl.String(), Lines: lines})
	}
}

// offenderTTL is how long the ban after before bans in a row lasts: first,
// doubled for each of them, up to max.
func offenderTTL(first, max time.Duration, before int) time.Duration {
	ttl := first
	for range before {
		if ttl >= max/2 {
			return max
		}
		ttl *= 2
	}
	return min(ttl, max)
}

// offenderBudget counts the repeat offenders' bans this worker made in the
// current minute.
type offenderBudget struct {
	mu     sync.Mutex
	minute int64
	n      int
	logged int64 // when offenderSkipped last logged (Unix seconds)
}

// take spends one of limit bans for the minute of now, if one is left.
func (b *offenderBudget) take(now time.Time, limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := now.Unix() / 60; m != b.minute {
		b.minute, b.n = m, 0
	}
	if b.n >= limit {
		return false
	}
	b.n++
	return true
}

// offenderSkipped counts a repeat offender left unbanned for a bound, and
// says so at most once a minute.
func (s *Server) offenderSkipped(bound string, limit int) {
	s.Counters.OffenderBansSkipped.Add(1)
	now := time.Now().Unix()
	s.banBudget.mu.Lock()
	quiet := now-s.banBudget.logged < 60
	if !quiet {
		s.banBudget.logged = now
	}
	s.banBudget.mu.Unlock()
	if !quiet {
		s.log.Warn("repeat offenders not banned: state.offender_bans."+bound+" reached; their reputation still blocks them",
			"limit", limit, "skipped", s.Counters.OffenderBansSkipped.Load())
	}
}
