package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/confedit"
)

// configStream is where the workers pass on the changes they write into
// tempeh.yaml (cluster.redis), so a worker on another host makes them in
// its own file.
type configStream interface {
	Add([]byte)
	Range(ctx context.Context, start string, n int) ([]cluster.StreamEntry, error)
}

// shareConfig sends a change to the other workers.
func shareConfig(s configStream) func([]api.ConfigOp) {
	return func(ops []api.ConfigOp) {
		if b, err := json.Marshal(ops); err == nil {
			s.Add(b)
		}
	}
}

// followConfig makes in this worker's tempeh.yaml the changes the workers
// on other hosts wrote into theirs, every sync, in the order they made
// them; its own (by instance) it has. Where it read to is kept in the
// history directory, so a restart goes on from there. A worker's first
// start reads what the stream still holds, the oldest first: a worker
// that joins makes the changes the others made, and what it has already
// is made once, as every change.
func followConfig(ctx context.Context, s configStream, instance string, w *confedit.Writer, apply func(from string, ops []api.ConfigOp) error,
	every time.Duration, log *slog.Logger) {
	mark := ""
	if w != nil && w.History != "" {
		mark = filepath.Join(w.History, ".read-"+strings.ReplaceAll(instanceNode(instance), "/", "_"))
	}
	last := ""
	if mark != "" {
		if b, err := os.ReadFile(mark); err == nil {
			last = strings.TrimSpace(string(b))
		}
	}
	failing := false
	for range tickUntil(ctx, every) {
		if last == "" {
			last = "0-0"
		}
		entries, err := s.Range(ctx, cluster.After(last), 100)
		if err != nil {
			if !failing {
				log.Warn("config changes of the other workers not read", "err", err)
			}
			failing = true
			continue
		}
		failing = false
		for _, e := range entries {
			last = e.ID
			if e.Instance == instance {
				continue // this worker's own
			}
			var ops []api.ConfigOp
			if err := json.Unmarshal(e.Data, &ops); err != nil {
				log.Warn("a config change of another worker does not read", "from", e.Node, "err", err)
				continue
			}
			_ = apply(e.Node, ops) // the audit log says how it went
		}
		if len(entries) > 0 && mark != "" {
			if err := os.WriteFile(mark, []byte(last), 0o640); err != nil {
				log.Warn("where the config changes were read to is not kept", "err", err)
			}
		}
	}
}

// instanceNode is the node of an instance name, node/suffix: workers keep
// their place per node, across restarts that change the suffix.
func instanceNode(instance string) string {
	node, _, _ := strings.Cut(instance, "/")
	return node
}
