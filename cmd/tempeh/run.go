package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/backup"
	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/clientmeta"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/history"
	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/login"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/lookup"
	"github.com/0x3e4/tempeh/internal/nel"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/redis"
	"github.com/0x3e4/tempeh/internal/report"
	"github.com/0x3e4/tempeh/internal/rollout"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/sigma"
	"github.com/0x3e4/tempeh/internal/sitestyle"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/verify"
)

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file")
	fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	level, _ := logship.ParseLevel(cfg.Logging.Level)
	var console slog.Handler = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	if cfg.Logging.Format == "text" {
		console = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	}
	shipper, err := logship.New(cfg.Logging.Outputs, console)
	if err != nil {
		return err
	}
	defer func() {
		// Deliver what is still queued, but don't hang the shutdown on an
		// unreachable log server.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shipper.Close(ctx)
	}()
	// The audit records go to the audit file first, whatever the console's
	// level and the outputs, and to both with who acted and how it ended.
	auditLog, err := audit.Open(cfg.Audit)
	if err != nil {
		return err
	}
	defer auditLog.Close()
	log := slog.New(audit.Handler(shipper.Handler(console), auditLog))
	if cfg.Cluster.Node != "" {
		log = log.With("node", cfg.Cluster.Node)
	}
	slog.SetDefault(log)
	// SetDefault also routes the standard log package (net/http's TLS
	// handshake and proxy errors) through the shipper. Those lines are
	// triggered by clients at will: keep them on the console only.
	stdlog.SetFlags(0)
	stdWriter := slog.NewLogLogger(console, slog.LevelWarn).Writer()
	stdlog.SetOutput(stdWriter)
	for _, o := range cfg.Logging.Outputs {
		log.Info("shipping logs", "output", o.Name, "type", o.Type, "url", redactURL(o.URL), "streams", o.Streams, "events", o.Events)
	}

	for _, p := range []string{cfg.Events.Path, cfg.State.BansFile, cfg.State.RuleModesFile, cfg.Admin.TokenFile, cfg.Admin.ReadTokenFile, cfg.Challenge.KeyFile, cfg.Bots.Ranges.Cache, cfg.ProxyLists.Cache} {
		if p != "" && p != "-" {
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return err
			}
		}
	}
	if d := cfg.Sigma.CustomDir; d != "" {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}

	var cl *cluster.Cluster
	if r := cfg.Cluster.Redis; r.URL != "" {
		cl, err = cluster.New(cluster.Options{Redis: redis.Options{URL: r.URL, CAFile: r.CAFile}, Prefix: r.Prefix,
			Node: cfg.Cluster.Node, Sync: cfg.Cluster.Sync, Events: r.Events, Version: version}, log)
		if err != nil {
			return fmt.Errorf("cluster.redis: %w", err)
		}
		log.Info("cluster via redis", "addr", cl.Addr(), "prefix", r.Prefix, "connected", cl.Up())
		auditLog.ShareVia(cl.Audit())
		if u, err := url.Parse(r.URL); err == nil && u.Scheme == "redis" && !loopback(u.Hostname()) {
			log.Warn("cluster.redis.url is redis://, not rediss://: the password, the tokens and the challenge key cross the network unencrypted")
		}
	}

	modes, err := state.NewRuleModes(cfg.State.RuleModesFile)
	if err != nil {
		return err
	}
	bans, err := state.NewBans(cfg.State.BansFile)
	if err != nil {
		return err
	}
	// How often each rule matched, every worker together: in Redis with a
	// cluster, else next to the bans, so a rollout keeps the counts.
	hitsFile := ""
	if cfg.State.BansFile != "" {
		hitsFile = filepath.Join(filepath.Dir(cfg.State.BansFile), "rule-hits.json")
	}
	ruleHits, err := state.NewRuleHits(hitsFile)
	if err != nil {
		return err
	}
	// With Redis, bans and rule modes live there. Until it answers, the
	// files serve and syncShared tries again.
	bypass, err := state.NewBypasses(bypassFile(cfg))
	if err != nil {
		return err
	}
	hosts, err := state.NewHosts(stateFile(cfg, "hosts.json"))
	if err != nil {
		return err
	}
	routes, err := state.NewRoutes(stateFile(cfg, "routes.json"))
	if err != nil {
		return err
	}
	servers, err := state.NewServers(stateFile(cfg, "servers.json"))
	if err != nil {
		return err
	}
	purges, err := state.NewCachePurges(stateFile(cfg, "cache-purges.json"))
	if err != nil {
		return err
	}
	botRules, err := state.NewBots(stateFile(cfg, "bots.json"))
	if err != nil {
		return err
	}
	// Rule exceptions made on the dashboard where tempeh.yaml is not written.
	ruleExceptions, err := state.NewExceptions(stateFile(cfg, "rule_exceptions.json"))
	if err != nil {
		return err
	}
	tokens, err := state.NewTokens(stateFile(cfg, "tokens.json"))
	if err != nil {
		return err
	}
	// What the dashboard set as a secret (the Apprise server, its
	// destinations and key) takes effect at once, also when another worker
	// set it: the notifier is told on every change.
	var notifier atomic.Pointer[notify.Notifier]
	var lookups atomic.Pointer[lookup.Set]
	var reporter atomic.Pointer[report.Reporter]
	var feeds atomic.Pointer[feed.Set]
	var serviceKeysMu sync.Mutex
	serviceKeys := map[string]string{} // each service's key its lists were fetched with
	var feedLinksMu sync.Mutex
	feedLinks := map[string]string{} // the lists' links kept as secrets, as last seen
	var current atomic.Pointer[config.Config]
	current.Store(cfg)
	secrets, err := state.NewSecrets(stateFile(cfg, "secrets.json"), func(v map[string]string) {
		if n := notifier.Load(); n != nil {
			n.Configure(api.NotifyOptions(current.Load(), v))
		}
		if l := lookups.Load(); l != nil { // a key set or taken out takes effect at once
			cfg := current.Load()
			l.Update(cfg.Services(), func(id string) lookup.Options { return api.LookupOptions(cfg, v, id) })
		}
		if r := reporter.Load(); r != nil {
			r.Configure(api.ReportOptions(current.Load(), v))
		}
		// A service's lists (key: <service>) again at once with a new key,
		// and a list whose link is a secret once the link is set or changed
		// (it may come after the list, from another worker).
		if f := feeds.Load(); f != nil {
			serviceKeysMu.Lock()
			for id, key := range api.ServiceKeys(current.Load(), v) {
				if serviceKeys[id] != key {
					serviceKeys[id] = key
					f.Rekeyed(id)
				}
			}
			serviceKeysMu.Unlock()
			feedLinksMu.Lock()
			for name, link := range v {
				if list, ok := strings.CutPrefix(name, state.SecretFeedURL); ok && feedLinks[list] != link {
					f.Rekeyed("url:" + list)
				}
			}
			feedLinks = map[string]string{}
			for name, link := range v {
				if list, ok := strings.CutPrefix(name, state.SecretFeedURL); ok {
					feedLinks[list] = link
				}
			}
			feedLinksMu.Unlock()
		}
	})
	if err != nil {
		return err
	}
	offenders, err := state.NewOffenders(stateFile(cfg, "offenders.json"), cfg.State.OffenderBans.Forget)
	if err != nil {
		return err
	}
	// The proofs (proxy_proof) a worker has seen: required from the start
	// after that, on every worker.
	proofsSeen, err := state.NewProofsSeen(stateFile(cfg, "proofs-seen.json"))
	if err != nil {
		return err
	}
	// Where people use the dashboard from, written down while edge_push is
	// on: a ban of those is not handed on.
	edgeLists, err := state.NewEdgeLists(stateFile(cfg, "edge-push-lists.json"))
	if err != nil {
		return err
	}
	signedInFrom, err := state.NewSignedIn(stateFile(cfg, "signed-in.json"))
	if err != nil {
		return err
	}
	// privacy.addresses: pseudonymize: the key lives next to the bans, or in
	// Redis with several hosts, or in memory only.
	var pseudonyms *privacy.Pseudonyms
	if cfg.Privacy.Addresses == "pseudonymize" {
		var store privacy.Store
		switch {
		case cl != nil:
			store = privacy.InSet(cl.Set("privacy"))
		case stateFile(cfg, "privacy-key.json") != "":
			store = privacy.File(stateFile(cfg, "privacy-key.json"))
		}
		if pseudonyms, err = privacy.New(store); pseudonyms == nil {
			return err
		} else if err != nil {
			log.Warn("privacy: the shared key is not there yet; pseudonyms of this worker's own until it is", "err", err)
		}
		offenders.KeepUnder(func(p netip.Prefix) string { return pseudonyms.Stable(p.String()) })
		sigma.ClientGroup = pseudonyms.Of
		sigma.GroupText = pseudonyms.Text
		// net/http names the client in its lines ("TLS handshake error
		// from 203.0.113.7:51234"): tempeh's own log names it by pseudonym.
		stdlog.SetOutput(pseudonymizedWriter{w: stdWriter, p: pseudonyms})
		log.Info("client addresses are pseudonymized", "key_of", pseudonyms.Day())
	}
	var shares *state.Shares
	if cfg.Share.Enabled {
		if shares, err = state.NewShares(stateFile(cfg, "shares.json")); err != nil {
			return err
		}
	}
	// The tempehs that take this one's rules (rule_hub).
	hubNodes, err := state.NewHubNodes(stateFile(cfg, "rule-hub-nodes.json"), stateFile(cfg, "rule-hub-looks.json"))
	if err != nil {
		return err
	}
	// And the rules they sent up, until someone decides on them.
	hubInbox, err := state.NewHubInbox(stateFile(cfg, "rule-hub-inbox.json"))
	if err != nil {
		return err
	}
	var mcpStore *state.MCP // the MCP server's grants (dashboard.mcp)
	if cfg.Dashboard.MCP.Enabled() {
		if mcpStore, err = state.NewMCP(func(name string) string { return stateFile(cfg, name) }); err != nil {
			return err
		}
	}
	shareState := func() error { return nil }
	stateShared := true
	var sharedNow atomic.Bool // stateShared, for Settings > Status
	if cl != nil {
		// Until a table is shared, changes to it are refused (503): made to
		// this worker's file alone, a removed token, share, bypass, host or
		// route would come back when Redis answers, and a ban would be lost.
		bans.Pend()
		modes.Pend()
		bypass.Pend()
		hosts.Pend()
		routes.Pend()
		servers.Pend()
		purges.Pend()
		botRules.Pend()
		ruleExceptions.Pend()
		tokens.Pend()
		secrets.Pend()
		hubNodes.Pend()
		hubInbox.Pend()
		offenders.Pend()
		proofsSeen.Pend()
		signedInFrom.Pend()
		edgeLists.Pend()
		if shares != nil {
			shares.Pend()
		}
		if mcpStore != nil {
			mcpStore.Pend()
		}
		ruleHits.Pend()
		pending := []func() error{
			func() error { return modes.Share(cl.Set("rule_modes")) },
			func() error { return ruleHits.Share(cl.Set("rule_hits")) },
			func() error { return bans.Share(cl.Set("bans")) },
			func() error { return bypass.Share(cl.Set("bypass")) },
			func() error { return hosts.Share(cl.Set("hosts")) },
			func() error { return routes.Share(cl.Set("routes")) },
			func() error { return servers.Share(cl.Set("servers")) },
			func() error { return purges.Share(cl.Set("cache_purges")) },
			func() error { return botRules.Share(cl.Set("bot_rules")) },
			func() error { return ruleExceptions.Share(cl.Set("rule_exceptions")) },
			func() error { return tokens.Share(cl.Set("api_tokens")) },
			func() error { return secrets.Share(cl.Set("secrets")) },
			func() error { return hubNodes.Share(cl.Set("rule_hub_nodes"), cl.Set("rule_hub_looks")) },
			func() error { return hubInbox.Share(cl.Set("rule_hub_inbox")) },
			func() error { return offenders.Share(cl.Set("offenders")) },
			func() error { return proofsSeen.Share(cl.Set("proofs_seen")) },
			func() error { return signedInFrom.Share(cl.Set("signed_in")) },
			func() error { return edgeLists.Share(cl.Set("edge_push")) },
		}
		if shares != nil {
			pending = append(pending, func() error { return shares.Share(cl.Set("shares")) })
		}
		// Codes and refresh tokens are claimed before they are used, a rule a
		// node sent before it is decided on: changes to Redis are not atomic
		// across hosts.
		claim := func(name string, until time.Time) (bool, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return cl.Claim(ctx, name, until)
		}
		hubInbox.Claim = claim
		if mcpStore != nil {
			pending = append(pending, func() error { return mcpStore.Share(func(n string) state.Store { return cl.Set(n) }) })
			mcpStore.Claim = claim
		}
		shareState = func() error {
			for len(pending) > 0 {
				if err := pending[0](); err != nil {
					return err
				}
				pending = pending[1:]
			}
			return nil
		}
		if err := shareState(); err != nil {
			stateShared = false
			log.Warn("bans and rule modes not shared yet, using this worker's files", "err", err)
		}
	}
	sharedNow.Store(stateShared)
	// The exceptions the rules were last built with: a change made here
	// rebuilds them at once, one another worker made at the next sync.
	var builtExceptions atomic.Uint64
	builtExceptions.Store(ruleExceptions.Gen())
	rs, diag := cfg.BuildRules(modes.All(), ruleExceptions.List())
	logDiagnostics(log, diag)
	eng := engine.New(rs)

	evlog, err := events.Open(cfg.Events)
	if err != nil {
		return err
	}
	defer evlog.Close()
	if shipper != nil {
		evlog.Tap = shipper.Event
	}
	// The dashboard's own requests through the edge are no news to it.
	evlog.Quiet = func(e *events.Event) bool { return api.DashboardHost(current.Load(), e.Request.Host) }
	if cl != nil {
		evlog.ShareVia(cl)
	}
	tracker := state.NewTracker(cfg.State.MaxClients, cfg.State.PenaltyHalfLife)

	srv, err := edge.New(cfg, eng, tracker, bans, evlog, log)
	if err != nil {
		return err
	}
	shareDays := func() error { return nil }
	if cfg.Stats.Retention > 0 {
		srv.Stats = stats.New(cfg.Stats.Retention, cfg.Stats.TopK)
		srv.Stats.TrackHosts(cfg.Stats.Hosts, cfg.Stats.MaxHosts)
		// Before the restore below: what the days hold isn't counted twice.
		days := daysStore(cl)
		if err := srv.Stats.OpenHistory(historyDir(cfg), days); err != nil {
			log.Warn("the stats of past days are only partly there", "err", err)
		}
		shareDays = func() error { return srv.Stats.ShareHistory(days) }
		defer shareDays()
	}
	// What each host's traffic looks like: learned from every worker's
	// decisions, what was kept of it first, then the replay below.
	// What counts as good goes by the thresholds that run now, the host's own
	// (thresholds.hosts): a reload or the dashboard may change them.
	srv.Learn = learn.New(learn.Config{MaxHosts: cfg.Stats.MaxHosts, GoodBelow: goodBelow(cfg.Thresholds.Thresholds),
		GoodBelowFor: func(host string) int {
			if rs := srv.Engine.Rules(); rs != nil {
				return rs.For(host).GoodBelow()
			}
			return 0 // GoodBelow
		}})
	srv.SetAnomalySignal(cfg.Anomalies.Signal)
	restoreTraffic(cl, srv.Learn, trafficFile(cfg), log)
	// What each rule in shadow would have done enforced: the week kept, then
	// the replay below (what the kept ledger counted already is left out).
	srv.Rollout = rollout.New()
	rolloutKeeper(srv.Rollout, rolloutFile(cfg)).restore(cl, log)
	srv.Rollout.Stamp(srv.Engine.Rules())
	// The attacks: those kept, then the replay below.
	srv.Attacks = campaign.New()
	srv.Attacks.Ignore = func(ev *events.Event) bool { return ev.Decision.Reason == edge.ReasonMisdirected }
	attacksKeeper(srv.Attacks, attacksFile(cfg)).restore(cl, log)
	// Decisions and stats live in memory; bring back the last retention
	// period from the event logs (this worker's and the others') so a
	// restart or an image update keeps them.
	observe := func(ev *events.Event) {
		// One event that breaks a counter is skipped: here it would end the
		// process, the other workers' with it (they all follow the log),
		// and every restart that replays it.
		defer func() {
			if p := recover(); p != nil {
				log.Error("an event could not be counted; skipped", "panic", fmt.Sprint(p), "request_id", ev.Request.ID)
			}
		}()
		if srv.Stats != nil {
			srv.Stats.Add(edge.Observation(ev))
		}
		srv.Learn.Add(edge.LearnSample(ev))
		rs := srv.Engine.Rules()
		rs.Retag(ev.Decision.Matches) // the event log keeps no tags: the attacks sort by them
		rs.Retag(ev.ResponseMatches)
		srv.Rollout.Observe(ev, rs)
		srv.Attacks.Observe(ev, srv.Learn)
		// Restored ones and the other workers': this worker's own were
		// counted as they happened.
		key := ev.Request.Login.Client // a pseudonym, with privacy.addresses: pseudonymize
		if key == "" {
			key = edge.ClientKey(ev.Request.ClientIP)
		}
		srv.Logins.Seen(ev.Request.Login, key, ev.Request.Swarm.ID, ev.Request.Time)
		edge.LearnLogin(srv.Known, &ev.Request, ev.Request.Time)
		if s := &ev.Request.Session; s.ID != "" || len(s.Started) > 0 {
			if s.Client != "" {
				key = s.Client
			}
			srv.Logins.SeenSession(*s, edge.SessionAccount(&ev.Request.Login), key, ev.Request.Swarm.ID, edge.DeviceOf(&ev.Request), ev.Request.Time)
			srv.Logins.MarkSessions(s.Started, ev.Request.Login.Unusual)
		}
	}
	if cfg.LoginWatched() {
		keyFile := ""
		if cfg.State.BansFile != "" {
			keyFile = filepath.Join(filepath.Dir(cfg.State.BansFile), "login.key")
		}
		key, err := sharedToken(cl, "login-key", "", keyFile, 0o600, true, log)
		if err != nil {
			return fmt.Errorf("login key: %w", err)
		}
		if key == "" {
			// No file to keep it in and no cluster: one per process. An
			// empty key would make the pseudonyms a hash anyone can invert
			// with a list of addresses.
			key = randomToken()
			log.Warn("login key is this process's own: set state.bans_file to keep account counts across restarts")
		}
		srv.Logins = login.New(cfg.Login.Endpoints, cfg.Login.Window, []byte(key)).WithLong(cfg.Login.LongWindow)
		if cfg.Login.Sessions.Enabled {
			srv.Logins.WithSessions(cfg.Login.Sessions.TTL, cfg.Login.Sessions.Paths)
		}
		// The accounts' good logins, kept between runs: without the key's
		// file they name pseudonyms no later run makes again.
		if cfg.LoginUnusual() {
			srv.Known = login.NewKnown(cfg.Login.Unusual.KnownOptions).WithDistance(geo.Distance)
			knownKeeper(srv.Known, knownFile(cfg)).restore(cl, log)
		}
	}
	// As far back as the stats keep, a day, the logins' long window and
	// the sessions'.
	since := time.Now().Add(-max(cfg.Stats.Retention, 24*time.Hour, srv.Logins.Long(), srv.Logins.SessionTTL()))
	if srv.Stats != nil && srv.Stats.HistoryEmpty() {
		since = time.Time{} // the first days come from everything still in the logs
	}
	// The stats' minutes kept in Redis come back first (keepMinutes): the
	// stream replayed below holds fewer decisions than a busy day has. What
	// it replays of a minute put back counts for the days only.
	if cl != nil && srv.Stats != nil {
		if n := restoreMinutes(cl, srv.Stats, cfg.Stats.Retention, log); n > 0 {
			log.Info("restored stats minutes from redis", "minutes", n)
		}
	}
	restored, err := evlog.Restore(since, observe)
	if err != nil {
		log.Warn("event log only partly restored", "events", restored, "err", err)
	} else if restored > 0 {
		log.Info("restored decisions and stats from the event log", "events", restored, "since", since.UTC().Format(time.RFC3339))
	}
	if srv.Stats != nil {
		srv.Stats.Unseal()
	}
	srv.Bypass = bypass
	srv.Hosts = hosts
	srv.Routes = routes
	srv.Servers = servers
	srv.CachePurges = purges
	srv.Offenders = offenders
	srv.KeepProofs(proofsSeen)
	srv.Privacy = pseudonyms
	srv.Bots = botRules
	srv.Shares = shares
	hub := &ruleHub{cfg: current.Load, rules: eng.Rules, secrets: secrets, nodes: hubNodes, inbox: hubInbox, log: log, cl: cl, version: version, wake: make(chan struct{}, 1)}
	srv.RuleHub = hub
	// The look of each host's own pages, for pages.from_site.
	srv.SetSites(sitestyle.New(srv.SiteGet, stateFile(cfg, "site-looks.json"), log))
	if dir := cfg.AgentSearchDir(); dir != "" {
		// Search for agents (agent_search): the indexes next to the bans.
		srv.AgentSearch = &agentsearch.Service{Dir: dir, Get: srv.CrawlGet, Log: log}
		configureSearch(srv.AgentSearch, cfg)
	}
	srv.Blocklist = state.NewBlocklist(cfg.Kernel.MaxEntries)
	// What other workers escalated is taken as this worker would escalate
	// it: nothing of kernel.never_escalate here (a worker on an older
	// config), and nothing expiring more than twice escalate_ttl from now,
	// or a day if that is longer (workers may run another escalate_ttl).
	srv.Blocklist.Accept = cfg.MayEscalateRange
	srv.Blocklist.MaxTTL = max(2*cfg.Kernel.EscalateTTL, 24*time.Hour)
	srv.Notifier = notify.New(api.NotifyOptions(cfg, secrets.Values()), log)
	notifier.Store(srv.Notifier)
	hub.notify = srv.Notifier
	if o := srv.Notifier.Options(); o.AppriseURL != "" {
		log.Info("notifications via apprise", "url", redactURL(o.AppriseURL), "events", o.Events)
	}
	var lkShared lookup.Shared // the answers and the daily counts, with cluster.redis
	if cl != nil {
		lkShared = cl
	}
	srv.Lookups = lookup.NewSet(lkShared, log) // the services' lookups (integrations: GreyNoise, AbuseIPDB, ...)
	srv.Lookups.Update(cfg.Services(), func(id string) lookup.Options { return api.LookupOptions(cfg, secrets.Values(), id) })
	lookups.Store(srv.Lookups)
	// Reports to AbuseIPDB (reports.abuseipdb), checked first at its lookups;
	// the cooldown and the day's count shared as the lookups' are.
	var repShared report.Shared
	if cl != nil {
		repShared = cl
	}
	srv.Reporter = report.New(api.ReportOptions(cfg, secrets.Values()), repShared, api.ReportCheck(srv.Lookups), lookup.PublicOnly(), log)
	reporter.Store(srv.Reporter)
	// Network error reports from browsers (nel), kept together through
	// Redis as the reports to AbuseIPDB are; there even while nel is off,
	// so a reload turns it on.
	if cl != nil {
		srv.NEL = nel.NewStore(cl)
	} else {
		srv.NEL = nel.NewStore(nil)
	}
	// What the sites' pages load, as browsers report it (page_scripts): one
	// inventory for every worker with Redis; this worker's file besides.
	srv.PageScripts = newPageScripts(cfg, cl, srv.Notifier, log)
	pageScriptsKeeper(srv.PageScripts, pageScriptsFile(cfg)).restore(nil, log)
	if err := srv.PageScripts.Sync(); err != nil {
		log.Warn("the other workers' page scripts not read", "err", err)
	}
	// The waiting room (tempeh ctl wait): one queue per host for every worker
	// with Redis, else this worker's own.
	if cl != nil {
		srv.Room = room.New(room.NewShared(cl), cfg.RoomFor)
	} else {
		srv.Room = room.New(room.NewMemory(), cfg.RoomFor)
	}
	srv.Load = room.NewLoad() // how each host's upstream copes: waiting_room.auto opens the room on it
	switch o := srv.Reporter.Options(); {
	case o.Enabled:
		log.Info("reports to abuseipdb", "dry_run", o.DryRun, "daily_limit", o.DailyLimit, "cooldown", o.Cooldown)
	case cfg.Reports.AbuseIPDB.Enabled:
		log.Warn("reports to abuseipdb are enabled but off", "why", api.ReportOffWhy(cfg, secrets.Values()))
	}
	for _, id := range srv.Lookups.IDs() {
		if o := srv.Lookups.Client(id).Options(); o.Enabled {
			log.Info("lookups", "service", id, "daily_limit", o.DailyLimit, "min_score", o.MinScore, "key", o.Key != "")
		} else if cfg.Lookups[id].Enabled {
			log.Warn("a lookup is enabled but off", "service", id, "why", api.LookupOffWhy(cfg, secrets.Values(), id))
		}
	}
	bans.OnChange = srv.Blocklist.Bump // bans are part of the kernel blocklist
	if cl != nil {
		// The distinct counts of clients and swarms are merged across
		// workers: they hash with the same key.
		key, err := sharedToken(cl, "hash-key", "", "", 0, true, log)
		if err != nil {
			return err
		}
		cluster.SetHashKey([]byte(key))
		cl.Watch("hash-key", func(k string) { cluster.SetHashKey([]byte(k)) })
		srv.ShareVia(cl)
		sigma.ShareCorrelations() // every worker counts the correlations of all
		cl.Share("correlations", sigma.Correlations, true)
		if id := srv.Identity; id != nil {
			// A signed request whose nonce any worker has seen is a replay.
			id.Signatures.Claim = func(nonce string, until time.Time) (bool, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
				defer cancel()
				return cl.Claim(ctx, "nonce:"+nonce, until)
			}
		}
	}
	if cfg.GeoIP.Database != "" {
		db, err := geo.Open(cfg.GeoIP.Database)
		if err != nil {
			return fmt.Errorf("geoip.database: %w", err)
		}
		srv.Geo = db
		if db.Loaded() {
			log.Info("geoip database loaded", "path", db.Path(), "database", db.Info())
		} else {
			log.Warn("geoip database not found yet; `tempeh geoip sync` downloads it, and it is picked up within a minute", "path", db.Path())
		}
	}
	if cfg.GeoIP.ASNDatabase != "" {
		db, err := geo.Open(cfg.GeoIP.ASNDatabase)
		if err != nil {
			return fmt.Errorf("geoip.asn_database: %w", err)
		}
		srv.Networks = db
		if !db.Loaded() {
			log.Warn("network database not found yet; `tempeh geoip sync` downloads it, and it is picked up within a minute", "path", db.Path())
		}
	}
	// Always, though empty: a reload or the dashboard may add a list.
	feedDir := cfg.Feeds.Dir
	if feedDir == "" && cfg.State.BansFile != "" {
		feedDir = filepath.Join(filepath.Dir(cfg.State.BansFile), "feeds")
	}
	srv.Feeds = feed.New(cfg.Feeds.Lists, cfg.Feeds.Every, feedDir, log)
	// A list that names a key gets it from here: the service's, from its
	// environment variable or the dashboard's secrets (as its lookups take
	// it). A list sends no client's address, so pseudonyms do
	// not keep it off.
	srv.Feeds.Secret = func(name string) string {
		if list, ok := strings.CutPrefix(name, "url:"); ok { // a list's link with its token
			return secrets.Values()[state.SecretFeedURL+list]
		}
		key, _ := api.ServiceKey(current.Load(), secrets.Values(), name)
		return key
	}
	serviceKeysMu.Lock()
	serviceKeys = api.ServiceKeys(cfg, secrets.Values())
	serviceKeysMu.Unlock()
	feeds.Store(srv.Feeds)
	if cfg.GeoIP.Header != "" && len(cfg.TrustedProxies) == 0 {
		log.Warn("geoip.header is only read from trusted_proxies, and none are set", "header", cfg.GeoIP.Header)
	}

	token, err := sharedToken(cl, "admin-token", cfg.Admin.Token, cfg.Admin.TokenFile, 0o600, false, log)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("admin API needs a token: set TEMPEH_ADMIN_TOKEN or admin.token_file")
	}
	// Group-readable, so a companion such as `tempeh enforce` running in
	// tempeh's group can use it; the admin token stays owner-only.
	readToken, err := sharedToken(cl, "read-token", cfg.Admin.ReadToken, cfg.Admin.ReadTokenFile, 0o640, false, log)
	if err != nil {
		return err
	}
	challengeKey, err := sharedToken(cl, "challenge-key", "", cfg.Challenge.KeyFile, 0o600, true, log)
	if err != nil {
		return fmt.Errorf("challenge.key_file: %w", err)
	}
	if cl != nil {
		// A worker that started without Redis made up its own key and
		// tokens; once Redis answers it signs with the cluster's key. The
		// tokens are fixed until a restart.
		cl.Watch("challenge-key", func(k string) { srv.SetChallengeKey([]byte(k)) })
		for _, name := range []string{"admin-token", "read-token"} {
			cl.Watch(name, func(string) {
				log.Warn("this worker's token differs from the cluster's: restart it to use the cluster's", "token", name)
			})
		}
	}
	if challengeKey != "" {
		srv.SetChallengeKey([]byte(challengeKey))
	} else if cfg.Cluster.Node != "" && cl == nil {
		log.Warn("challenge.key_file is not set: every worker signs clearances with a key of its own, so a client that moves to another worker is challenged again")
	}

	dashAuth, err := dashboardAuth(cfg, cl, log)
	if err != nil {
		return err
	}

	// Decisions older than the ring, read back from the log system when someone
	// pages past it.
	// A failing setup turns it off, not tempeh: it only reads back what is
	// older, and the gateway may be what the way to a fixed image goes
	// through.
	older, err := history.New(cfg.Events.History)
	historyOff := ""
	if err != nil {
		historyOff = err.Error()
		log.Error("older decisions are not read back: events.history is off until it is fixed and tempeh restarted", "err", err)
	}
	if older != nil {
		log.Info("decisions older than the ring are read back", "from", older.Name(), "url", redactURL(cfg.Events.History.URL))
	}

	var reloadMu sync.Mutex
	// What the uploaded and synced Sigma rules looked like at the last
	// reload; another worker uploading, removing or syncing changes it.
	var shared atomic.Value
	shared.Store(sharedSigma(cfg))
	configFile := configWriter(cfg, *cfgPath)
	admin := &api.API{
		Version:    version,
		Edge:       srv,
		Token:      token,
		ReadToken:  readToken,
		Modes:      modes,
		Exceptions: ruleExceptions,
		RuleHits:   ruleHits,
		// Read once at startup: changing who may scrape needs a restart.
		MetricsAuth: cfg.Admin.MetricsAuth,
		Log:         log,
		LogShipper:  shipper,
		Config:      current.Load,
		Secrets:     secrets,
		Started:     time.Now(),
		Auth:        dashAuth,
		Tokens:      tokens,
		MCP:         mcpStore,
		History:     older,
		HistoryOff:  historyOff,
		Audit:       auditReader(cfg, cl),
		ConfigFile:  configFile,
		Storage:     storage(cfg, cl, &sharedNow),
		Reload: func() (*config.Diagnostics, error) {
			reloadMu.Lock()
			defer reloadMu.Unlock()
			// Re-read the config file for rule paths and Sigma options;
			// listeners and upstream need a restart to change.
			fresh, err := config.Load(*cfgPath)
			if err == nil {
				err = srv.ReloadCertificates(fresh)
			}
			if err != nil {
				srv.Notifier.Notify(notify.Event{Kind: notify.ReloadError, Severity: notify.Failure,
					Title: "config reload failed", Lines: []string{err.Error(), "the previous configuration stays active"}})
				return nil, err
			}
			builtExceptions.Store(ruleExceptions.Gen())
			rs, diag := fresh.BuildRules(modes.All(), ruleExceptions.List())
			// Against what the process started with, not the last reload:
			// a change only a restart takes up stays listed on every reload
			// until then, not only on the first one after it.
			diag.Restart = restartOnly(cfg, fresh)
			for _, what := range diag.Restart {
				log.Warn("tempeh.yaml changed what a reload does not take up; restart tempeh to apply it", "changed", what)
			}
			eng.Swap(rs)
			srv.SetLimits(fresh)
			srv.Feeds.Update(fresh.Feeds.Lists)
			logDashboardProof(log, dashAuth != nil, current.Load(), fresh)
			logEdgePush(log, current.Load(), fresh, cfg, api.NotifyOptions(fresh, secrets.Values()))
			current.Store(fresh)
			hub.Look()
			cl.SetRouting(api.RoutingHash(fresh))
			srv.Notifier.Configure(api.NotifyOptions(fresh, secrets.Values()))
			srv.SetAnomalySignal(fresh.Anomalies.Signal)
			if srv.AgentSearch != nil {
				configureSearch(srv.AgentSearch, fresh)
			}
			srv.Lookups.Update(fresh.Services(), func(id string) lookup.Options { return api.LookupOptions(fresh, secrets.Values(), id) })
			srv.Reporter.Configure(api.ReportOptions(fresh, secrets.Values()))
			shared.Store(sharedSigma(fresh))
			logDiagnostics(log, diag)
			notifyDiagnostics(srv.Notifier, diag)
			reloadGeo(srv.Geo, log)
			return diag, nil
		},
	}
	if cl != nil {
		admin.PolicyStore = cl.Set("policy:custom")
		admin.Cluster = cl
		admin.Shared = cl
		cl.SetRouting(api.RoutingHash(cfg)) // the editor shows which workers run with a change
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cl != nil && srv.Stats != nil {
		go keepMinutes(ctx, cl, srv.Stats, cfg.Stats.Retention, log)
	}
	// What was learned, and what the rules in shadow would have done, are
	// kept once more as tempeh stops, once the server has stopped (below);
	// run waits for it, or an update would lose up to an hour of them.
	stopped := make(chan struct{})
	trafficSaved := trafficKeeper(srv.Learn, trafficFile(cfg)).keep(stopped, cl, log)
	rolloutSaved := rolloutKeeper(srv.Rollout, rolloutFile(cfg)).keep(stopped, cl, log)
	attacksSaved := attacksKeeper(srv.Attacks, attacksFile(cfg)).keep(stopped, cl, log)
	scriptsSaved := pageScriptsKeeper(srv.PageScripts, pageScriptsFile(cfg)).keep(stopped, nil, log)
	go syncPageScripts(ctx, srv.PageScripts, cl != nil, log)
	knownSaved := make(chan struct{})
	if srv.Known != nil {
		knownSaved = knownKeeper(srv.Known, knownFile(cfg)).keep(stopped, cl, log)
	} else {
		close(knownSaved)
	}
	go tickAttacks(ctx, srv.Attacks)
	go func() {
		var noted int64
		for now := range tickUntil(ctx, time.Second) {
			srv.TickRooms(ctx, now)
			srv.WatchLoad(ctx, now)
			// The queues, for the statistics, once in every ten seconds: a
			// tick that comes late or skips one second still takes its slot.
			if slot := now.Unix() / 10; slot != noted {
				noted = slot
				srv.NoteRooms(now)
			}
		}
	}()
	go watchAnomalies(ctx, cl, srv.Learn, srv.Notifier, log)

	syncer := &sigmaSyncer{cfg: current.Load, rules: eng.Rules, modes: modes, reload: admin.Reload,
		notify: srv.Notifier, log: log, client: &http.Client{Timeout: 5 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" || len(via) >= 5 {
					return fmt.Errorf("redirect to %s refused", req.URL.Scheme)
				}
				return nil
			}}}
	admin.SigmaSync = syncer
	if cl != nil {
		syncer.cl = cl
		admin.SigmaStore = cl.Set("sigma:custom")
	}
	go syncer.run(ctx)
	sources := &sourceSyncer{cfg: current.Load, rules: eng.Rules, reload: admin.Reload, notify: srv.Notifier, log: log,
		client: rulesource.Client(), cl: cl, secrets: secrets.Values}
	admin.RuleHub = hub
	hub.hold.Store(cl != nil)
	go hub.run(ctx)
	admin.RuleSources = sources
	go sources.run(ctx)
	if list := cfg.RuleSources.Sources; len(list) > 0 {
		log.Info("rule sources", "sources", sourceNames(list), "every", cfg.RuleSources.Every.String(), "dir", cfg.RuleSourcesDir())
	}
	// The bans handed on to a CDN (edge_push): on or off with a reload.
	pusher := &edgepush.Pusher{Options: func() *edgepush.Options { return edgeOptions(current.Load(), cfg) },
		Protected: srv.CDN.Prefixes, SignedIn: signedInFrom.From, Proven: srv.ClientsProven, Bans: bans, Lists: edgeLists, Shared: newEdgeShared(cfg, cl),
		// Without all of the bans, or the ranges that are never handed on,
		// the list would be changed for nothing and back again.
		Ready: func() bool { return sharedNow.Load() && srv.CDN.Tried() },
		// While everyone is let in, no more go to the list.
		Bypassed: func() bool { b, on := bypass.Active(""); return on && b.Mode == "" },
		Client:   edgepush.NewClient(lookup.PublicOnly()), Tell: tellEdgePush(ctx, cl, srv.Notifier), Node: cfg.Cluster.Node, Log: log}
	admin.EdgePush, admin.SignedIn = pusher, signedInFrom
	logEdgePush(log, nil, cfg, cfg, srv.Notifier.Options())
	// The CDN lists a worker refreshes (proxy_lists): the last good ones
	// count until the first download.
	if err := srv.CDN.Load(); err != nil {
		log.Warn("cached CDN address lists unreadable", "err", err)
	}
	if names := cfg.RefreshedProxies(); len(names) > 0 {
		go srv.CDN.Run(ctx, cfg.ProxyLists.Refresh, log)
		log.Info("refreshing CDN address lists", "proxies", names, "every", cfg.ProxyLists.Refresh)
	}
	go pusher.Run(ctx)
	if id := srv.Identity; id != nil {
		// The last good address lists verify until the first download.
		if err := id.Ranges.Load(); err != nil {
			log.Warn("cached bot address lists unreadable", "err", err)
		}
		go id.Ranges.Run(ctx, cfg.Bots.Ranges.Refresh, log)
		go refreshAgentKeys(ctx, id.Signatures)
		log.Info("verifying bots", "address_lists", len(cfg.Bots.Ranges.Sources), "signature_agents", id.Signatures.Agents())
	}
	if d := cfg.Sigma.Sync.Dir; d != "" {
		st := syncer.Status()
		log.Info("sigma sync", "dir", d, "every", cfg.Sigma.Sync.Every.String(), "version", st.Version, "rules", st.Rules)
	}

	go func() {
		// SIGHUP reloads rules, like nginx -s reload.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		for range hup {
			d, err := admin.Reload()
			auditReload(log, "SIGHUP", d, err)
		}
	}()

	go srv.Notifier.Run(ctx)
	srv.Lookups.Start(ctx)
	go srv.Reporter.Run(ctx)
	go srv.Sites.Run(ctx)
	go srv.Notifier.WatchAttacks(ctx, srv.Counters.Blocked.Load, func() []string { return attackSummary(srv) })

	if cfg.WatchRules > 0 {
		go watchRules(ctx, cfg.WatchRules, *cfgPath, current.Load, admin.Reload, log)
	}
	if srv.Geo != nil {
		go watchGeo(ctx, srv.Geo, log)
	}
	if srv.Networks != nil {
		go watchGeo(ctx, srv.Networks, log)
	}
	if srv.Feeds != nil {
		go srv.Feeds.Run(ctx)
	}
	learnedDone := make(chan struct{})
	go func() {
		defer close(learnedDone)
		keepLearned(ctx, srv.APIs, learnedStore(cfg, cl), cfg.Cluster.Node, log)
	}()
	defer func() {
		stop()   // also when run ends with an error: the loop saves once more and ends
		select { // the last save, on the way out
		case <-learnedDone:
		case <-time.After(10 * time.Second):
		}
	}()
	// What the workers share through Redis beyond the counters: the
	// uploaded and synced Sigma rules, the kernel blocklist, and bans and
	// rule modes if Redis was down at the start.
	var more func(report func(string, error)) bool
	if cl != nil {
		mirror := &sigmaMirror{set: cl.Set("sigma:custom")}
		policies := &sigmaMirror{set: cl.Set("policy:custom")}
		var unmirrored *engine.RuleSet // hub.mirrored
		brought := &sigmaMirror{set: cl.Set(sourceSetName).Within(sourceTimeout), ext: rulesource.StateFile("", "")}
		follower := &sigmaFollower{set: cl.Set(sigmaSetName).Within(sigmaSetTimeout)}
		more = func(report func(string, error)) bool {
			reload := false
			if !stateShared {
				err := shareState()
				report("bans and rule modes not shared", err)
				stateShared = err == nil
				sharedNow.Store(stateShared)
				reload = stateShared // the store's rule modes
			}
			report("kernel blocklist not exchanged", srv.Blocklist.Exchange())
			_, err := mirror.sync(current.Load().Sigma.CustomDir)
			report("uploaded sigma rules not mirrored", err)
			changed, err := policies.sync(current.Load().CustomPolicies())
			report("added rules not mirrored", err)
			if err == nil {
				unmirrored = hub.mirrored(changed, unmirrored)
			}
			reload = reload || changed
			if cfg := current.Load(); len(cfg.RuleSources.Sources) > 0 {
				changed, err = brought.sync(cfg.RuleSourcesDir())
				report("rules of the sources not mirrored", err)
				reload = reload || changed
			}
			report("synced sigma rules not mirrored", follower.sync(current.Load(), log))
			return reload
		}
		go cl.Run(ctx)
	}
	// Exceptions another worker made need the rules rebuilt here too.
	clusterMore := more
	more = func(report func(string, error)) bool {
		changed := clusterMore != nil && clusterMore(report)
		report("rule exceptions not reloaded", ruleExceptions.Refresh())
		return changed || ruleExceptions.Gen() != builtExceptions.Load()
	}
	// Changes written into tempeh.yaml reach the workers on other hosts,
	// which make them in their own files.
	if cl != nil {
		admin.ShareConfig = shareConfig(cl.Config())
		go followConfig(ctx, cl.Config(), cl.Instance(), configFile, admin.ApplyShared, max(cfg.Cluster.Sync, time.Second), log)
	}
	// What the dashboard kept in the data directory before tempeh wrote its
	// file goes into it, once; until it can, it stays in effect there.
	go func() {
		for {
			if _, err := admin.TakeIntoFile(); err == nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	// Snapshots of the setup (backup): the store is there when there is a
	// place for it; the daily one is made when backup.daily is on now.
	if dir := cfg.BackupDir(); dir != "" {
		admin.Backups = &backup.Store{Dir: dir, Keep: cfg.Backup.Keep, Version: version, Node: cfg.Cluster.Node}
		go dailySnapshots(ctx, admin, current.Load, log)
	}
	if srv.AgentSearch != nil {
		go srv.AgentSearch.Run(ctx)
	}
	go syncShared(ctx, cfg.Cluster.Sync, bans, modes, func() error { return ruleHits.Flush(engineHits(eng)) }, func() bool { return sharedSigma(current.Load()) != shared.Load() },
		more, admin.Reload, log)
	go func() {
		var pruned time.Time
		written := configFile.Version()
		for range tickUntil(ctx, max(cfg.Cluster.Sync, time.Second)) {
			// Another worker wrote a change into tempeh.yaml: take it up. A
			// change made by hand waits for a reload, as ever.
			if v := configFile.Version(); v != written {
				written = v
				if _, err := admin.Reload(); err != nil {
					log.Warn("tempeh.yaml changed by another worker, not reloaded", "err", err)
				}
			}
			// Repeat offenders go once forget has passed, not when the table
			// is full: kept, they say who was banned long after it matters.
			if time.Since(pruned) >= time.Minute {
				pruned = time.Now()
				if err := offenders.Prune(); err != nil && !errors.Is(err, state.ErrNotShared) {
					log.Warn("forgotten repeat offenders not removed", "err", err)
				}
				if err := signedInFrom.Prune(); err != nil && !errors.Is(err, state.ErrNotShared) {
					log.Warn("addresses the dashboard was used from not removed", "err", err)
				}
			}
			if err := bypass.Refresh(); err != nil {
				log.Warn("bypass not reloaded", "err", err)
			}
			if err := hosts.Refresh(); err != nil {
				log.Warn("hosts not reloaded", "err", err)
			}
			if err := routes.Refresh(); err != nil {
				log.Warn("routes not reloaded", "err", err)
			}
			if err := servers.Refresh(); err != nil {
				log.Warn("server states not reloaded", "err", err)
			}
			if err := purges.Refresh(); err != nil {
				log.Warn("cache purges not reloaded", "err", err)
			}
			srv.ApplyPurges()
			if err := botRules.Refresh(); err != nil {
				log.Warn("bot rules not reloaded", "err", err)
			}
			if err := tokens.Refresh(); err != nil {
				log.Warn("api tokens not reloaded", "err", err)
			}
			if err := secrets.Refresh(); err != nil {
				log.Warn("dashboard secrets not reloaded", "err", err)
			}
			if err := hubNodes.Refresh(); err != nil {
				log.Warn("the hub's nodes not reloaded", "err", err)
			}
			if err := hubInbox.Refresh(); err != nil {
				log.Warn("the rules the hub's nodes sent not reloaded", "err", err)
			}
			if err := offenders.Refresh(); err != nil {
				log.Warn("repeat offenders not reloaded", "err", err)
			}
			if err := proofsSeen.Refresh(); err != nil {
				log.Warn("proofs seen not reloaded", "err", err)
			}
			if err := signedInFrom.Refresh(); err != nil {
				log.Warn("addresses the dashboard is used from not reloaded", "err", err)
			}
			if err := edgeLists.Refresh(); err != nil {
				log.Warn("which lists at the CDN are tempeh's not reloaded", "err", err)
			}
			if pseudonyms != nil {
				if err := pseudonyms.Sync(); err != nil {
					log.Warn("privacy key not synced", "err", err)
				}
			}
			if shares != nil {
				if err := shares.Refresh(); err != nil {
					log.Warn("shared links not reloaded", "err", err)
				}
			}
			if mcpStore != nil {
				if err := mcpStore.Refresh(); err != nil {
					log.Warn("mcp grants not reloaded", "err", err)
				}
			}
		}
	}()
	go evlog.Follow(ctx, cfg.Cluster.Sync, observe)
	defer bans.FlushHits()
	defer func() { _ = ruleHits.Flush(engineHits(eng)) }()
	if cfg.Cluster.Node != "" {
		var others []string
		for _, n := range evlog.Nodes()[1:] {
			if n.Up != nil && *n.Up {
				others = append(others, n.Name)
			}
		}
		log.Info("cluster worker", "events", cfg.Events.File(), "running", others)
	}

	if m := cfg.Dashboard.MCP; m.Enabled() {
		// The consent page's forms are signed with a key all workers share:
		// the page may come from one and the answer go to another.
		keyFile := ""
		if cfg.State.BansFile != "" {
			keyFile = filepath.Join(filepath.Dir(cfg.State.BansFile), "mcp.key")
		}
		key, err := sharedToken(cl, "mcp-key", "", keyFile, 0o600, true, log)
		if err != nil {
			return fmt.Errorf("mcp key: %w", err)
		}
		if key == "" {
			key = randomToken()
			log.Warn("the MCP consent key is this process's own: with several workers, set state.bans_file so they share it")
		}
		admin.MCPKey = []byte(key)
		admin.ClientMeta = clientmeta.New(nil)
		ln, err := edge.ListenTCP(m.Listen)
		if err != nil {
			return err
		}
		mcpSrv := &http.Server{Handler: admin.MCPHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
		log.Info("mcp server listening", "addr", ln.Addr().String(), "url", m.URL, "write", m.Write, "registration", m.Registration)
		go func() {
			if err := mcpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("mcp server", "err", err)
			}
		}()
		defer mcpSrv.Close()
	}
	if cfg.Admin.Listen != "" {
		ln, err := edge.ListenTCP(cfg.Admin.Listen)
		if err != nil {
			return err
		}
		log.Info("admin api listening", "addr", ln.Addr().String())
		if a, ok := ln.Addr().(*net.TCPAddr); ok && a.IP.IsLoopback() && cfg.Cluster.Node != "" {
			log.Warn("admin.listen is on loopback: a load balancer in front cannot check this worker's /healthz and will take it for down; use \":9000\" and do not publish the port",
				"addr", ln.Addr().String())
		}
		adminSrv := &http.Server{Handler: admin.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := adminSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("admin api", "err", err)
			}
		}()
		defer adminSrv.Close()
	}
	if cfg.Dashboard.Listen != "" {
		ln, err := edge.ListenTCP(cfg.Dashboard.Listen)
		if err != nil {
			return err
		}
		if dashAuth != nil {
			log.Info("dashboard listening, signing in with OpenID Connect", "addr", ln.Addr().String(), "issuer", cfg.Dashboard.OIDC.Issuer)
			if cfg.Dashboard.Roles.Empty() {
				log.Warn("dashboard.roles names nobody: everyone the provider signs in may read, nobody may change anything")
			}
		} else if cfg.Dashboard.ProxyProof.SecretFile != "" {
			log.Info("dashboard listening for the login proxy, which proves itself with a secret", "addr", ln.Addr().String(), "header", cfg.Dashboard.ProxyProof.Header)
		} else {
			log.Warn("dashboard listening without authentication: whoever reaches it past your login proxy gets in too; set dashboard.proxy_proof", "addr", ln.Addr().String())
		}
		dashSrv := &http.Server{Handler: admin.DashboardHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := dashSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("dashboard", "err", err)
			}
		}()
		defer dashSrv.Close()
	}
	if srv.Stats != nil {
		go func() {
			failing := false
			for range tickUntil(ctx, time.Minute) {
				err := shareDays()
				if err != nil && !failing {
					log.Warn("could not keep the stats of past days", "err", err)
				}
				failing = err != nil
			}
		}()
	}
	err = srv.Run(ctx)
	close(stopped)
	late := time.After(15 * time.Second)
	for _, done := range []chan struct{}{trafficSaved, rolloutSaved, attacksSaved, knownSaved, scriptsSaved} {
		select {
		case <-done:
		case <-late:
			log.Warn("what tempeh worked out was not all kept in time as it stopped")
			return err
		}
	}
	return err
}

func logDiagnostics(log *slog.Logger, d *config.Diagnostics) {
	for _, err := range d.PolicyErrors {
		log.Error("policy rule not loaded", "err", err)
	}
	for _, w := range d.PolicyWarnings {
		log.Warn("check the rules, routes or roles", "warning", w)
	}
	for _, f := range d.Sigma.Failed {
		log.Warn("sigma rule not loaded", "file", f.File, "reason", f.Reason)
	}
	log.Info("rules loaded", "policies", d.Policies, "sigma", len(d.Sigma.Loaded),
		"sigma_skipped", len(d.Sigma.Skipped), "sigma_failed", len(d.Sigma.Failed))
}

// notifyDiagnostics reports rules that failed to load after a reload.
func notifyDiagnostics(n *notify.Notifier, d *config.Diagnostics) {
	if d.OK() {
		return
	}
	var lines []string
	for _, err := range d.PolicyErrors {
		lines = append(lines, "policy: "+notify.Untrusted(err.Error(), 200))
	}
	for _, f := range d.Sigma.Failed {
		lines = append(lines, "sigma: "+notify.Untrusted(f.File, 120)+": "+notify.Untrusted(f.Reason, 200))
	}
	n.Notify(notify.Event{Kind: notify.ReloadError, Severity: notify.Failure,
		Title: fmt.Sprintf("%d rules failed to load", len(lines)), Lines: lines})
}

// attackSummary lists the top offenders of the last minutes for the
// "attack started" message.
func attackSummary(srv *edge.Server) []string {
	if srv.Stats == nil {
		return nil
	}
	rep := srv.Stats.Query(2*time.Minute, 2*time.Minute, 3)
	var lines []string
	add := func(label string, kvs []stats.KV, render func(string) string) {
		parts := make([]string, len(kvs))
		for i, kv := range kvs {
			parts[i] = fmt.Sprintf("%s (%d)", render(kv.Key), kv.Count)
		}
		if len(parts) > 0 {
			lines = append(lines, label+": "+strings.Join(parts, ", "))
		}
	}
	text := func(s string) string { return notify.Untrusted(s, 60) }
	add("top blocked clients", rep.Top[stats.BlockedClients], text)
	add("top rules", rep.Top[stats.Rules], text)
	add("top blocked paths", rep.Top[stats.BlockedPaths], func(s string) string { return notify.Path(s, 60) })
	return lines
}

// logDashboardProof says what a reload did to dashboard.proxy_proof, which
// the start's log line named. oidc says that this process signs people in
// itself, whatever the file says since.
func logDashboardProof(log *slog.Logger, oidc bool, old, fresh *config.Config) {
	was, is := old.Dashboard.ProxyProof, fresh.Dashboard.ProxyProof
	switch {
	case oidc || fresh.Dashboard.Listen == "" || fresh.Dashboard.Auth != "proxy":
	case is.SecretFile == "" && (was.SecretFile != "" || old.Dashboard.Auth != "proxy"): // or back from an oidc no restart started
		log.Warn("the dashboard runs without dashboard.proxy_proof now: whoever reaches the dashboard past your login proxy gets in too")
	case is.SecretFile != "" && was.Header != is.Header:
		log.Info("the dashboard asks the login proxy for its secret now", "header", is.Header)
	}
}

// redactURL hides credentials in a URL for logging.
func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	u.User = url.User("***")
	return u.String()
}

// pseudonymizedWriter writes the standard log package's lines with every
// address in them as its pseudonym.
type pseudonymizedWriter struct {
	w io.Writer
	p *privacy.Pseudonyms
}

func (pw pseudonymizedWriter) Write(b []byte) (int, error) {
	if _, err := pw.w.Write([]byte(pw.p.Text(string(b)))); err != nil {
		return 0, err
	}
	return len(b), nil
}

// loadToken returns value if set, else the content of file, creating the
// file with a random token on first start. Both empty: no token. Workers
// starting together agree on one token: the first creates it under a lock.
func loadToken(value, file string, perm os.FileMode, log *slog.Logger) (string, error) {
	if value != "" || file == "" {
		return value, nil
	}
	dir, base := filepath.Split(file)
	unlock, err := flock.Lock(filepath.Join(dir, "."+base+".lock"))
	if err != nil {
		return "", err
	}
	defer unlock()
	if data, err := os.ReadFile(file); err == nil {
		if t := strings.TrimSpace(string(data)); t != "" {
			return t, nil
		}
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	if err := os.WriteFile(file, []byte(token+"\n"), perm); err != nil {
		return "", err
	}
	log.Info("generated token", "file", file)
	return token, nil
}

// refreshAgentKeys fetches the signature agents' keys now and every hour,
// so the first signed request already finds them.
func refreshAgentKeys(ctx context.Context, s *verify.Signatures) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.Refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// watchGeo loads a new GeoIP database file within a minute of it appearing
// or changing (after `tempeh geoip sync`), without a restart.
func watchGeo(ctx context.Context, db *geo.DB, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			reloadGeo(db, log)
		}
	}
}

// sharedSigma summarizes the rules workers change for each other, those of
// the rule sources and the Sigma rules:
// the ones uploaded through the admin API and the synced SigmaHQ set.
func sharedSigma(cfg *config.Config) string {
	var files []string
	if cfg.Sigma.CustomDir != "" {
		files, _ = policy.Expand([]string{cfg.Sigma.CustomDir})
	}
	if cfg.Sigma.Sync.Dir != "" {
		files = append(files, filepath.Join(cfg.Sigma.Sync.Dir, config.SyncedSigmaPointer))
	}
	return config.Signature(append(files, cfg.RuleSourceFiles()...))
}

// syncShared picks up what other workers sharing the data directory
// changed through their admin API: bans, rule modes, uploaded and synced Sigma
// rules. It also writes the ban hits counted here and drops the expired
// bans every half minute. With a single worker it finds little to do.
func syncShared(ctx context.Context, every time.Duration, bans *state.Bans, modes *state.RuleModes, flushRuleHits func() error,
	sigmaChanged func() bool, more func(report func(string, error)) bool, reload func() (*config.Diagnostics, error), log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	flush := time.NewTicker(30 * time.Second)
	defer flush.Stop()
	// Report a failure once, not every second until it is fixed.
	lastErr := map[string]string{}
	report := func(what string, err error) {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != lastErr[what] && msg != "" {
			log.Error(what, "err", err)
		}
		lastErr[what] = msg
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			report("ban hits not written", bans.FlushHits())
			report("rule hits not written", flushRuleHits())
			report("expired bans not removed", bans.Prune())
		case <-t.C:
			report("bans not reloaded", bans.Refresh())
			changed, err := modes.Refresh()
			report("rule modes not reloaded", err)
			if more != nil && more(report) {
				changed = true
			}
			if changed || sigmaChanged() {
				log.Info("rule modes, rule exceptions or shared Sigma rules changed, reloading")
				_, err := reload()
				report("reload failed", err)
			}
		}
	}
}

func reloadGeo(db *geo.DB, log *slog.Logger) {
	if db == nil {
		return
	}
	changed, err := db.Reload()
	switch {
	case os.IsNotExist(err):
		// not downloaded yet; Open already said so
	case err != nil:
		log.Error("geoip database not reloaded, keeping the previous one", "path", db.Path(), "err", err)
	case changed:
		log.Info("geoip database loaded", "path", db.Path(), "database", db.Info())
	}
}

// watchRules reloads when a policy, Sigma or config file changes. Polling
// keeps it dependency-free and works on bind mounts and network
// filesystems where inotify events are unreliable.
func watchRules(ctx context.Context, every time.Duration, cfgPath string, cfg func() *config.Config,
	reload func() (*config.Diagnostics, error), log *slog.Logger) {
	last := config.Signature(cfg().WatchedFiles(cfgPath))
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sig := config.Signature(cfg().WatchedFiles(cfgPath))
		if sig == last {
			continue
		}
		log.Info("rule files changed, reloading")
		d, err := reload()
		auditReload(log, "file change", d, err)
		if err != nil {
			continue
		}
		// Recompute after the reload: the file list may have changed.
		last = config.Signature(cfg().WatchedFiles(cfgPath))
	}
}

// daysStore is where workers on different hosts leave closed days.
func daysStore(cl *cluster.Cluster) stats.HistoryStore {
	if cl == nil {
		return nil
	}
	return cl.Set("stats-days").Within(10 * time.Second)
}

// bypassFile keeps the bypasses, in the same place for all workers.
func bypassFile(cfg *config.Config) string { return stateFile(cfg, "bypass.json") }

// stateFile is a file next to state.bans_file, where all workers find it;
// "" keeps that state in memory.
func stateFile(cfg *config.Config, name string) string {
	if cfg.State.BansFile == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfg.State.BansFile), name)
}

// historyDir is where the days are kept, one directory for all workers on a
// data directory.
func historyDir(cfg *config.Config) string {
	if cfg.Stats.HistoryDir != "" || cfg.State.BansFile == "" {
		return cfg.Stats.HistoryDir
	}
	return filepath.Join(filepath.Dir(cfg.State.BansFile), "stats")
}

// tickUntil yields every d until ctx ends.
func tickUntil(ctx context.Context, d time.Duration) <-chan time.Time {
	out := make(chan time.Time)
	go func() {
		defer close(out)
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				select {
				case out <- now:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out
}

// auditReader reads the audit records back for the dashboard and the API:
// with cluster.redis from the stream every worker writes to, else from the
// files of the workers that share this data directory. Nil without an
// audit file.
func auditReader(cfg *config.Config, cl *cluster.Cluster) *audit.Reader {
	if cfg.Audit.Path == "" {
		return nil
	}
	r := &audit.Reader{Opt: cfg.Audit}
	if cl != nil {
		s := cl.Audit()
		r.Shared = func(ctx context.Context, fn func([]byte) bool) error {
			return s.Back(ctx, func(e cluster.StreamEntry) bool { return fn(e.Data) })
		}
	}
	return r
}

// auditReload records a reload tempeh made by itself, for a signal or a
// changed file, on the audit stream: who changed the files is not known,
// but that the rules in effect changed is.
func auditReload(log *slog.Logger, trigger string, d *config.Diagnostics, err error) {
	if err != nil {
		log.Error("config reload failed", logship.StreamKey, logship.StreamAudit, "trigger", trigger,
			"outcome", audit.OutcomeFailure, "err", err)
		return
	}
	attrs := []any{logship.StreamKey, logship.StreamAudit, "trigger", trigger,
		"policies", d.Policies, "sigma", len(d.Sigma.Loaded), "failed", len(d.PolicyErrors) + len(d.Sigma.Failed)}
	if len(d.Restart) > 0 {
		attrs = append(attrs, "restart", d.Restart) // settings changed that only a restart takes up
	}
	log.Info("config reloaded", attrs...)
}

// configWriter writes the changes made on the dashboard or through the
// admin API into tempeh.yaml (write_config), keeping the versions before
// in the data directory; nil without a config file.
func configWriter(cfg *config.Config, path string) *confedit.Writer {
	if path == "" {
		return nil
	}
	return &confedit.Writer{Path: path, History: stateFile(cfg, "config-history"),
		Validate: func(p string) error { _, err := config.Load(p); return err }}
}

// engineHits are the rule hits this worker counted since it started, by
// rule id, as the engine has them now.
func engineHits(eng *engine.Engine) map[string]uint64 {
	m := map[string]uint64{}
	for _, st := range eng.Rules().Stats() {
		m[st.ID] = st.Hits
	}
	return m
}

// minuteKey names a kept stats minute in Redis.
func minuteKey(m int64) string { return "stats-minute:" + strconv.FormatInt(m, 10) }

// restoreMinutes puts back the stats minutes of the retention period that
// keepMinutes left in Redis, and says how many. Redis not answering puts
// back none: the event log's replay is what there is then.
func restoreMinutes(cl *cluster.Cluster, agg *stats.Aggregator, retention time.Duration, log *slog.Logger) int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := time.Now().Unix() / 60
	n, bad := 0, 0
	for m := now - int64(retention/time.Minute) + 1; m <= now; m++ {
		v, err := cl.Get(ctx, minuteKey(m))
		if err != nil {
			if ctx.Err() != nil {
				log.Warn("stats minutes only partly restored from redis", "minutes", n, "err", ctx.Err())
				break
			}
			continue
		}
		if v == "" {
			continue
		}
		if agg.RestoreMinute(v) != nil {
			bad++
			continue
		}
		n++
	}
	if bad > 0 {
		log.Warn("stats minutes in redis that do not read", "minutes", bad)
	}
	return n
}

// keepMinutes leaves each closed stats minute in Redis for the retention
// period, so a worker that replaces this one (a rollout) has them. Every
// worker counts every worker's decisions, so whichever writes a minute
// writes the same; a minute is written two minutes after it closes, once
// the other workers' late decisions are in. The keys expire on their own.
func keepMinutes(ctx context.Context, cl *cluster.Cluster, agg *stats.Aggregator, retention time.Duration, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	last := time.Now().Unix()/60 - 2 // put back or replayed already
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now().Unix() / 60
		for m := last + 1; m <= now-2; m++ {
			if data, ok := agg.Minute(m); ok {
				c, cancel := context.WithTimeout(ctx, 5*time.Second)
				// How many waited at once is read off the queues each worker
				// sees, not counted from the shared decisions: the most of
				// what this worker and one that wrote the minute before saw.
				if kept, err := cl.Get(c, minuteKey(m)); err == nil && kept != "" {
					data = stats.MaxWaiting(data, kept)
				}
				err := cl.PutFor(c, minuteKey(m), data, retention+time.Hour)
				cancel()
				if err != nil {
					if !failing {
						log.Warn("stats minute not kept in redis", "err", err)
					}
					failing = true
					break // again at the next tick, from this minute
				}
				failing = false
			}
			last = m
		}
	}
}

// dailySnapshots makes the day's snapshot of the setup (backup.daily): a
// minute after the start, then every hour, it is made when none was made
// today and the setup changed since the newest one.
func dailySnapshots(ctx context.Context, admin *api.API, cfg func() *config.Config, log *slog.Logger) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Minute):
	}
	for {
		if cfg().Backup.Daily {
			if m, made, err := admin.DailySnapshot(); err != nil {
				log.Warn("the daily snapshot of the setup was not made", "err", err)
			} else if made {
				log.Info("daily snapshot of the setup made", "snapshot", m.ID)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// configureSearch gives the search for agents the hosts and bounds of a
// (reloaded) configuration.
func configureSearch(s *agentsearch.Service, cfg *config.Config) {
	a := cfg.AgentSearch
	hosts := cfg.AgentSearchHosts()
	if !cfg.Features.AgentSearchOn() {
		hosts = nil // no host searched nor crawled; the indexes on disk stay for when it is on again
	}
	s.Configure(hosts, agentsearch.Options{MaxPages: a.MaxPages, Depth: a.Depth, Every: cfg.AgentSearchEvery()}, a.Every, "https")
}
