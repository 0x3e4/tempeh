package main

import (
	"context"
	"encoding/base64"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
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
func goodBelow(th engine.Thresholds) int {
	low := th.Block
	for _, t := range []int{th.Challenge, th.Tarpit} {
		if t > 0 && t < low {
			low = t
		}
	}
	return max(low/2, 1)
}

// trafficFile is the file that keeps it; "" with no stats directory.
func trafficFile(cfg *config.Config) string {
	if dir := historyDir(cfg); dir != "" {
		return filepath.Join(dir, "learned-traffic.json.gz")
	}
	return ""
}

// restoreTraffic puts back what was kept, the file's and Redis's merged.
// What does not read is said and left out: the learner starts over then.
func restoreTraffic(cl *cluster.Cluster, l *learn.Learner, file string, log *slog.Logger) {
	if file != "" {
		if data, err := os.ReadFile(file); err == nil {
			if err := l.Restore(data); err != nil {
				log.Warn("what was learned of the traffic does not read", "file", file, "err", err)
			}
		} else if !os.IsNotExist(err) {
			log.Warn("what was learned of the traffic not read", "file", file, "err", err)
		}
	}
	if cl == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := cl.Get(ctx, trafficKey)
	if err != nil || v == "" {
		return
	}
	data, err := base64.StdEncoding.DecodeString(v)
	if err == nil {
		err = l.Restore(data)
	}
	if err != nil {
		log.Warn("what was learned of the traffic in redis does not read", "err", err)
	}
}

// keepTraffic forgets what is too old and keeps the rest every hour, and
// once more when tempeh stops.
func keepTraffic(ctx context.Context, cl *cluster.Cluster, l *learn.Learner, file string, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	failing := false
	for {
		stopping := false
		select {
		case <-ctx.Done():
			stopping = true
		case <-t.C:
		}
		l.Forget()
		if err := saveTraffic(cl, l, file); err != nil {
			if !failing {
				log.Warn("what was learned of the traffic not kept", "err", err)
			}
			failing = true
		} else {
			failing = false
		}
		if stopping {
			return
		}
	}
}

func saveTraffic(cl *cluster.Cluster, l *learn.Learner, file string) error {
	data, err := l.Snapshot()
	if err != nil {
		return err
	}
	if file != "" {
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			return err
		}
		if err := state.WriteFileAtomic(file, data, 0o640); err != nil {
			return err
		}
	}
	if cl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return cl.PutFor(ctx, trafficKey, base64.StdEncoding.EncodeToString(data), trafficKept)
	}
	return nil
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
