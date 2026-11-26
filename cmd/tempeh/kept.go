package main

import (
	"context"
	"encoding/base64"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/state"
)

// kept is what tempeh keeps between runs of what it worked out itself:
// what it learned of the traffic, what its rules in shadow would have done
// (rollout). It is written to a file next to the stats and, with a
// cluster, to Redis, every hour and once more as tempeh stops, and read
// back from both as it starts. Every worker works it out from every
// worker's decisions, so whichever writes it writes the same.
type kept struct {
	what   string        // for the log: "what was learned of the traffic"
	key    string        // in Redis
	file   string        // "" with no stats directory
	ttl    time.Duration // how long Redis keeps it without a write
	state  keptState
	forget func() // drops what is too old, before each write; may be nil
}

type keptState interface {
	Snapshot() ([]byte, error)
	Restore(data []byte) error
}

// restore puts back what was kept, the file's and Redis's. What does not
// read is said and left out: it starts over then.
func (k kept) restore(cl *cluster.Cluster, log *slog.Logger) {
	if k.file != "" {
		if data, err := os.ReadFile(k.file); err == nil {
			if err := k.state.Restore(data); err != nil {
				log.Warn(k.what+" does not read", "file", k.file, "err", err)
			}
		} else if !os.IsNotExist(err) {
			log.Warn(k.what+" not read", "file", k.file, "err", err)
		}
	}
	if cl == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := cl.Get(ctx, k.key)
	if err != nil || v == "" {
		return
	}
	data, err := base64.StdEncoding.DecodeString(v)
	if err == nil {
		err = k.state.Restore(data)
	}
	if err != nil {
		log.Warn(k.what+" in redis does not read", "err", err)
	}
}

// keep writes it every hour, and once more when stop closes: once the
// server has stopped, so the requests it finished on its way out are in
// it. done closes after that last write, for run to wait on.
func (k kept) keep(stop <-chan struct{}, cl *cluster.Cluster, log *slog.Logger) (done chan struct{}) {
	done = make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		failing := false
		for {
			stopping := false
			select {
			case <-stop:
				stopping = true
			case <-t.C:
			}
			if k.forget != nil {
				k.forget()
			}
			if err := k.save(cl); err != nil {
				if !failing {
					log.Warn(k.what+" not kept", "err", err)
				}
				failing = true
			} else {
				failing = false
			}
			if stopping {
				return
			}
		}
	}()
	return done
}

func (k kept) save(cl *cluster.Cluster) error {
	data, err := k.state.Snapshot()
	if err != nil {
		return err
	}
	if k.file != "" {
		if err := os.MkdirAll(filepath.Dir(k.file), 0o750); err != nil {
			return err
		}
		if err := state.WriteFileAtomic(k.file, data, 0o640); err != nil {
			return err
		}
	}
	if cl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return cl.PutFor(ctx, k.key, base64.StdEncoding.EncodeToString(data), k.ttl)
	}
	return nil
}
