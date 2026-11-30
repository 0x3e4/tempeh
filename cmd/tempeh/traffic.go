package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/login"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/rollout"
)

// What tempeh learned of each host's traffic (internal/learn) is kept in a
// file next to the stats and, with a cluster, in Redis, so a restart or a
// rollout keeps the two weeks it took to learn. Every worker learns from
// every worker's decisions, so whichever writes it writes the same.

// trafficKey names what was learned in Redis.
const trafficKey = "learned-traffic"

// trafficKept is how long Redis keeps it without a write: longer than
// what it holds is remembered.
const trafficKept = 15 * 24 * time.Hour

// goodBelow is the score a request tempeh learns from stays under: half the
// lowest threshold that acts.
func goodBelow(th engine.Thresholds) int { return th.GoodBelow() }

// trafficFile is the file that keeps it; "" with no stats directory.
func trafficFile(cfg *config.Config) string {
	if dir := historyDir(cfg); dir != "" {
		return filepath.Join(dir, "learned-traffic.json.gz")
	}
	return ""
}

// trafficKeeper keeps what was learned of the traffic (kept.go).
func trafficKeeper(l *learn.Learner, file string) kept {
	return kept{what: "what was learned of the traffic", key: trafficKey, file: file, ttl: trafficKept, state: l, forget: l.Forget}
}

// restoreTraffic puts back what was kept, the file's and Redis's merged.
func restoreTraffic(cl *cluster.Cluster, l *learn.Learner, file string, log *slog.Logger) {
	trafficKeeper(l, file).restore(cl, log)
}

func saveTraffic(cl *cluster.Cluster, l *learn.Learner, file string) error {
	return trafficKeeper(l, file).save(cl)
}

// rolloutKey names the rollout ledger in Redis, rolloutKept how long Redis
// keeps it without a write: longer than the week it holds.
const (
	rolloutKey  = "rollout-ledger"
	rolloutKept = 9 * 24 * time.Hour
)

// rolloutFile is the file that keeps what the rules in shadow would have
// done; "" with no stats directory.
func rolloutFile(cfg *config.Config) string {
	if dir := historyDir(cfg); dir != "" {
		return filepath.Join(dir, "rollout-ledger.json.gz")
	}
	return ""
}

// rolloutKeeper keeps what each rule in shadow would have done enforced.
func rolloutKeeper(l *rollout.Ledger, file string) kept {
	return kept{what: "what the rules in shadow would have done", key: rolloutKey, file: file, ttl: rolloutKept, state: l, forget: l.Forget}
}

// attacksKey names the attacks in Redis, attacksKept how long Redis keeps
// them without a write: longer than the week the ended ones are kept.
const (
	attacksKey  = "attacks"
	attacksKept = 9 * 24 * time.Hour
)

// attacksFile is the file that keeps the attacks; "" with no stats
// directory.
func attacksFile(cfg *config.Config) string {
	if dir := historyDir(cfg); dir != "" {
		return filepath.Join(dir, "attacks.json.gz")
	}
	return ""
}

// knownKey names the accounts' good logins in Redis, knownKept how long
// Redis keeps them without a write.
const (
	knownKey  = "login-known"
	knownKept = 30 * 24 * time.Hour
)

// knownFile keeps the accounts' good logins (login.unusual) next to the
// login key, whose pseudonyms they hold; "" with nowhere to keep them.
func knownFile(cfg *config.Config) string {
	if cfg.State.BansFile != "" {
		return filepath.Join(filepath.Dir(cfg.State.BansFile), "login-known.json.gz")
	}
	if dir := historyDir(cfg); dir != "" {
		return filepath.Join(dir, "login-known.json.gz")
	}
	return ""
}

// knownKeeper keeps the accounts' good logins (login.Known).
func knownKeeper(k *login.Known, file string) kept {
	return kept{what: "the accounts' good logins", key: knownKey, file: file, ttl: knownKept, state: k, forget: k.Forget}
}

// attacksKeeper keeps the attacks, under way and ended (internal/campaign).
func attacksKeeper(t *campaign.Tracker, file string) kept {
	return kept{what: "the attacks", key: attacksKey, file: file, ttl: attacksKept, state: t, forget: t.Tick}
}

// watchAnomalies holds each closed minute against what is normal, says in
// the log what opened and ended, and alerts (notify kind anomaly). In a
// cluster every worker sees the same, so only the one that claims an
// anomaly first sends its alert.
func watchAnomalies(ctx context.Context, cl *cluster.Cluster, l *learn.Learner, n *notify.Notifier, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// One alert a host for what opened, one for what ended: a flood is
		// often several metrics at once.
		groups := map[string]*notify.Event{}
		var order []string
		for _, c := range l.Tick() {
			a := c.Anomaly
			what, title, severity := "ended", "traffic back to normal", notify.Success
			if c.Opened {
				what, title, severity = "opened", "traffic anomaly", notify.Warning
			}
			log.Info("traffic anomaly "+what, "host", a.Host, "route", a.Route, "metric", a.Metric, "kind", a.Kind,
				"per_minute", a.Value, "normal", a.Normal, "id", a.ID)
			if !n.Enabled(notify.Anomaly) || !claimed(ctx, cl, "anomaly:"+a.ID+":"+what) {
				continue
			}
			host := (&learn.Anomaly{Host: a.Host}).Where()
			key := what + " " + host
			ev := groups[key]
			if ev == nil {
				ev = &notify.Event{Kind: notify.Anomaly, Severity: severity, Title: title + ": " + host}
				groups[key] = ev
				order = append(order, key)
			}
			ev.Lines = append(ev.Lines, a.Lines()...)
		}
		for _, k := range order {
			n.Notify(*groups[k])
		}
	}
}

// claimed says whether this worker is the one to do name: always without
// a cluster, the first to claim it with one. Redis not answering lets
// every worker do it: a duplicate alert beats a lost one.
func claimed(ctx context.Context, cl *cluster.Cluster, name string) bool {
	if cl == nil {
		return true
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ok, err := cl.Claim(c, name, time.Now().Add(48*time.Hour))
	return ok || err != nil
}

// tickAttacks ends the attacks that fell quiet, every minute, also when no
// decision comes to end them.
func tickAttacks(ctx context.Context, t *campaign.Tracker) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.Tick()
		}
	}
}
