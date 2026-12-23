package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// edgeShared is what the workers keep together of edge_push: the last look
// at the CDN's list, next to the bans or in Redis, and which of them leads,
// the one that writes the list. Only Run's goroutine asks for the lead.
type edgeShared struct {
	file string           // without cl
	cl   *cluster.Cluster // nil: the workers share the directory
	held func()           // gives the lead up; without cl
}

const (
	edgeLookKey = "edge_push:look"
	edgeLeadKey = "edge_push:lead"
	// edgeLease is how long the lead lasts in Redis without being renewed.
	// It counts for edgeSpare less, so that what a worker began under it is
	// over before another one leads.
	edgeLease = 2 * time.Minute
	edgeSpare = 30 * time.Second
)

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

func (s *edgeShared) Lead(ctx context.Context) (time.Time, error) {
	began := time.Now()
	if s.cl != nil {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		leads, err := s.cl.Lead(ctx, edgeLeadKey, edgeLease)
		if err != nil || !leads {
			return time.Time{}, err
		}
		return began.Add(edgeLease - edgeSpare), nil
	}
	if s.held == nil {
		// The kernel gives it up when this process is gone, however it ends.
		held, err := flock.TryLock(s.file+".lock", 0)
		if errors.Is(err, flock.ErrLocked) {
			return time.Time{}, nil
		}
		if err != nil {
			return time.Time{}, err
		}
		s.held = held
	}
	return began.Add(edgeLease - edgeSpare), nil
}

func (s *edgeShared) Free(ctx context.Context) (bool, error) {
	if s.cl == nil {
		held, _ := flock.Held(s.file + ".lock") // no such file: nobody ever led
		return !held, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	who, err := s.cl.Get(ctx, edgeLeadKey)
	return who == "", err
}

func (s *edgeShared) Yield() {
	if s.cl == nil {
		if s.held != nil {
			s.held()
			s.held = nil
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.cl.Unlead(ctx, edgeLeadKey) // or it runs out
}

// tellEdgePush sends a message of edge_push's, by one of the workers.
func tellEdgePush(ctx context.Context, cl *cluster.Cluster, n *notify.Notifier) func(string, notify.Event) {
	return func(key string, ev notify.Event) {
		if claimed(ctx, cl, key) {
			n.Notify(ev)
		}
	}
}

// edgeOptions are the settings of edge_push as now has them. How addresses
// are kept goes by the start, as everywhere (privacy.addresses). So does
// where tempeh writes down which entries are its own: without a place for
// that the list is only looked at, or they would stay on it for good after a
// restart.
func edgeOptions(now, start *config.Config) *edgepush.Options {
	o := now.EdgePushOptions()
	o.NoAddress = start.Privacy.Addresses == "pseudonymize"
	if o.Mode == edgepush.ModeOn && !edgeKept(start) {
		o.Mode = edgepush.ModeDryRun
	}
	return o
}

func edgeKept(start *config.Config) bool {
	return start.State.BansFile != "" || start.Cluster.Redis.URL != ""
}

// logEdgePush says how edge_push is set, at the start (was is nil) and when
// a reload changed it, and what looks wrong about it that is no error. n is
// where messages go to.
func logEdgePush(log *slog.Logger, was, cfg, start *config.Config, n notify.Options) {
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
	log.Info("edge_push", "mode", e.Mode, "provider", e.CDN(), "list", e.List().ID, "sources", e.Sources)
	if e.Mode == edgepush.ModeOn {
		if !edgeKept(start) {
			log.Warn("edge_push: mode: on counts from the next start, and is a dry run until then: tempeh was started without state.bans_file and cluster.redis, so it cannot write down which entries at the CDN are its own")
		}
		if n.AppriseURL == "" || !slices.Contains(n.Events, notify.EdgePush) {
			log.Warn("edge_push: nobody is told when the CDN goes on refusing people whose ban is over: set notify.apprise_url, and edge_push in notify.events")
		}
		if cfg.Cluster.Redis.URL != "" && cfg.State.BansFile == "" {
			log.Warn("edge_push: which entries at the CDN are tempeh's is kept in Redis alone: should Redis lose its data, they stay on the list; set state.bans_file")
		}
	}
	cdn := edgepush.CDNs[e.CDN()]
	if e.MaxEntries > cdn.Room {
		log.Warn(fmt.Sprintf("edge_push: %s takes %d entries %s", cdn.Name, cdn.Room, cdn.RoomIn), "max_entries", e.MaxEntries)
	}
	proxy, in := e.List().Proxy(), start.NamedProxies()
	if proxy == "" && len(in) > 0 { // a load balancer of AWS's
		log.Warn("edge_push: the IP sets are for a load balancer (regional). Behind " + strings.Join(in, ", ") + " it sees that CDN's addresses: a rule there blocks nobody unless it goes by the header X-Forwarded-For. For CloudFront take sets of its own scope (global)")
	}
	// trusted_proxies and proxy_proof are as the start has them.
	automatic := slices.ContainsFunc(e.Sources, func(s string) bool { return s != state.FromPerson })
	if cdns := start.UnprovenProxies(); len(cdns) > 0 {
		if automatic {
			log.Warn("edge_push: only bans a person made are handed on: " + unprovenCDNs(cdns))
		}
	} else if proxy == "" || slices.Contains(in, proxy) {
		return
	} else if e.CDN() == edgepush.Cloudflare {
		log.Warn("edge_push: trusted_proxies does not name cloudflare. Behind a Cloudflare Tunnel that is right. Behind a proxy of your own that reads the visitor from Cloudflare's headers, anyone with a Cloudflare account can get someone else banned: set sources: [manual]. With no Cloudflare in front the list blocks nobody")
	} else {
		name := cdn.Name
		if e.CDN() == edgepush.AWSWAF {
			name = "CloudFront"
		}
		log.Warn(fmt.Sprintf("edge_push: trusted_proxies does not name %s. With no %s in front the list blocks nobody. Behind a proxy of your own that reads the visitor from %s's headers, anyone with an account there can get someone else banned: set sources: [manual]", proxy, name, name))
	}
}
