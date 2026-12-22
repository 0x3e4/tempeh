package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/state"
)

// edgeShared is what the workers keep together of edge_push: the last look
// at the CDN's list, next to the bans or in Redis, and the lock that lets
// one worker look at a time.
type edgeShared struct {
	file string           // without cl
	cl   *cluster.Cluster // nil: the workers share the directory
}

const edgeLookKey = "edge_push:look"

// newEdgeShared is nil when the workers share nothing: then each looks for
// itself, and there is only one.
func newEdgeShared(cfg *config.Config, cl *cluster.Cluster) edgepush.Shared {
	file := stateFile(cfg, "edge-push.json")
	if cl == nil && file == "" {
		return nil
	}
	return &edgeShared{file: file, cl: cl}
}

func (s *edgeShared) Load(ctx context.Context) ([]byte, error) {
	if s.cl == nil {
		data, err := os.ReadFile(s.file)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return data, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	v, err := s.cl.Get(ctx, edgeLookKey)
	return []byte(v), err
}

func (s *edgeShared) Save(ctx context.Context, data []byte) error {
	if s.cl == nil {
		return state.WriteFileAtomic(s.file, data, 0o640)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.cl.PutFor(ctx, edgeLookKey, string(data), 48*time.Hour)
}

func (s *edgeShared) Lock(wait time.Duration) (func(), error) {
	var unlock func()
	var err error
	if s.cl == nil {
		unlock, err = flock.TryLock(s.file+".lock", wait)
	} else {
		unlock, err = workerLock(s.cl, "edge-push", "", wait)
	}
	if errors.Is(err, flock.ErrLocked) {
		return nil, edgepush.ErrBusy
	}
	return unlock, err
}

// edgeOptions are the settings of edge_push as now has them. How addresses
// are kept goes by the start, as everywhere (privacy.addresses).
func edgeOptions(now, start *config.Config) *edgepush.Options {
	o := now.EdgePushOptions()
	o.NoAddress = start.Privacy.Addresses == "pseudonymize"
	return o
}

// logEdgePush says how edge_push is set, at the start (was is nil) and when
// a reload changed it, and what looks wrong about it that is no error.
func logEdgePush(log *slog.Logger, was, cfg *config.Config) {
	if was != nil && reflect.DeepEqual(was.EdgePush, cfg.EdgePush) {
		return
	}
	e := &cfg.EdgePush
	if !e.On() {
		if was != nil && was.EdgePush.On() {
			log.Info("edge_push is off")
		}
		return
	}
	log.Info("edge_push", "mode", e.Mode, "provider", "cloudflare", "list", e.Cloudflare.ListID, "sources", e.Sources)
	if !slices.Contains(cfg.NamedProxies(), "cloudflare") {
		log.Warn("edge_push: trusted_proxies does not name cloudflare: behind Cloudflare tempeh then takes its addresses for its clients', and with no Cloudflare in front its list blocks nobody")
	}
}
