package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/openapi"
	"github.com/0x3e4/tempeh/internal/state"
)

// learnedStore is where each worker keeps what it learned of the APIs: a
// field per worker in the cluster's Redis, or a file per worker next to
// the bans (nil without either: it stays in memory).
func learnedStore(cfg *config.Config, cl *cluster.Cluster) openapi.Store {
	if cl != nil {
		return clusterLearned{cl.Set("openapi:learned").Within(10 * time.Second)}
	}
	if dir := stateFile(cfg, "openapi-learned"); dir != "" {
		return fileLearned{dir}
	}
	return nil
}

type clusterLearned struct{ set *cluster.Set }

func (c clusterLearned) Save(node string, data []byte) error { return c.set.Put(node, string(data)) }

func (c clusterLearned) Load() (map[string][]byte, error) {
	m, _, err := c.set.Load()
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = []byte(v)
	}
	return out, nil
}

// fileLearned keeps a file per worker in dir, which the workers on one
// data volume share.
type fileLearned struct{ dir string }

func (f fileLearned) Save(node string, data []byte) error {
	if err := os.MkdirAll(f.dir, 0o750); err != nil {
		return err
	}
	return state.WriteFileAtomic(filepath.Join(f.dir, safeName(node)+".json"), data, 0o640)
}

func (f fileLearned) Load() (map[string][]byte, error) {
	entries, err := os.ReadDir(f.dir)
	if os.IsNotExist(err) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !e.Type().IsRegular() || len(out) >= 64 {
			continue
		}
		fh, err := os.Open(filepath.Join(f.dir, e.Name()))
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(fh, 32<<20+1))
		fh.Close()
		if err == nil {
			out[name] = data
		}
	}
	return out, nil
}

// safeName makes a worker's name a file name.
func safeName(s string) string {
	s = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			return c
		}
		return '-'
	}, s)
	if s == "" || strings.Trim(s, ".") == "" {
		return "worker"
	}
	return s
}

// keepLearned takes up what this worker learned of its APIs before it
// restarted, and from then on saves it every minute and reads what the
// other workers learned. It saves once more when ctx ends.
func keepLearned(ctx context.Context, apis *openapi.Set, st openapi.Store, node string, log *slog.Logger) {
	if st == nil {
		return
	}
	node = safeName(node)
	if err := apis.Persist(st, node); err != nil {
		log.Warn("openapi: what the workers learned of the APIs could not be read", "err", err)
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := apis.Sync(time.Now()); err != nil {
				log.Warn("openapi: what this worker learned of the APIs could not be saved", "err", err)
			}
			return
		case <-t.C:
			if err := apis.Sync(time.Now()); err != nil {
				log.Warn("openapi: what this worker learned of the APIs could not be saved", "err", err)
			}
		}
	}
}
