package main

import (
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
)

// storage says where this worker keeps each kind of state: in files on the
// data volume, in the cluster's Redis, or only in memory. Settings > Status
// and ctl status show it. shared reports whether the settings made at
// runtime live in Redis yet (they wait for it when it was down at the
// start).
func storage(cfg *config.Config, cl *cluster.Cluster, shared *atomic.Bool) func() []api.Storage {
	return func() []api.Storage {
		redis := cl != nil
		prefix := ""
		if redis {
			prefix = cfg.Cluster.Redis.Prefix
			if prefix == "" {
				prefix = "tempeh"
			}
			prefix += ":"
		}
		key := func(names ...string) string {
			for i, n := range names {
				names[i] = prefix + n
			}
			return strings.Join(names, ", ")
		}
		file := func(names ...string) string {
			var out []string
			for _, n := range names {
				if n != "" {
					out = append(out, n)
				}
			}
			return strings.Join(out, ", ")
		}
		dataDir := ""
		if cfg.State.BansFile != "" {
			dataDir = filepath.Dir(cfg.State.BansFile)
		}
		// Settings changed at runtime: Redis once shared, else the files
		// next to the bans, else memory.
		settings := func(what string, redisKeys []string, files ...string) api.Storage {
			switch {
			case redis && shared.Load():
				return api.Storage{What: what, Where: "redis", Detail: key(redisKeys...)}
			case file(files...) != "":
				s := api.Storage{What: what, Where: "file", Detail: file(files...)}
				if redis {
					s.Note = "Redis did not answer at the start; read from here, and changes wait until it does"
				}
				return s
			}
			return api.Storage{What: what, Where: "memory", Note: "lost on restart: set state.bans_file"}
		}
		out := []api.Storage{
			settings("Bans, rule modes and rule exceptions", []string{"bans", "rule_modes", "rule_exceptions"}, cfg.State.BansFile, cfg.State.RuleModesFile, stateFile(cfg, "rule_exceptions.json")),
			settings("Rule hits, every worker's", []string{"rule_hits"}, stateFile(cfg, "rule-hits.json")),
			settings("Repeat offenders (their count of bans)", []string{"offenders"}, stateFile(cfg, "offenders.json")),
			settings("Hosts, routes, bot rules, bypasses, servers drained or in maintenance", []string{"hosts", "routes", "bot_rules", "bypass", "servers"},
				stateFile(cfg, "hosts.json"), stateFile(cfg, "routes.json"), stateFile(cfg, "bots.json"), bypassFile(cfg), stateFile(cfg, "servers.json")),
			settings("Where the dashboard was used from in the last day (edge_push)", []string{"signed_in"}, stateFile(cfg, "signed-in.json")),
			settings("Which lists at the CDN hold tempeh's bans (edge_push)", []string{"edge_push"}, stateFile(cfg, "edge-push-lists.json")),
			settings("API tokens (their hashes)", []string{"api_tokens"}, stateFile(cfg, "tokens.json")),
			settings("Cache purges of the last hour", []string{"cache_purges"}, stateFile(cfg, "cache-purges.json")),
			settings("Secrets set on the dashboard (Apprise, service keys)", []string{"secrets"}, stateFile(cfg, "secrets.json")),
		}
		if cfg.RuleHub.On() {
			out = append(out, settings("The rules shared with other tempehs, and its nodes (hashes of their tokens)", []string{"rule_hub_nodes", "rule_hub_looks", "rules:hub"},
				stateFile(cfg, "rule-hub-nodes.json"), stateFile(cfg, "rule-hub-looks.json"), stateFile(cfg, "rule-hub.json")))
			if cfg.RuleHub.Inbox {
				out = append(out, settings("The rules its nodes sent, until someone decides on them", []string{"rule_hub_inbox"}, stateFile(cfg, "rule-hub-inbox.json")))
			}
		}
		if lookupsOn(cfg) {
			gn := api.Storage{What: "The lookups' answers and the day's counts (GreyNoise, AbuseIPDB, ...)", Where: "memory", Note: "this worker's own, lost on restart"}
			if redis {
				gn = api.Storage{What: gn.What, Where: "memory+redis", Detail: key("<service>:<address>") + ", " + key("<service>:day:<date>"),
					Note: "shared: each address asked once, the limit the workers' together"}
			}
			out = append(out, gn)
		}
		if cfg.Share.Enabled {
			out = append(out, settings("Shared links", []string{"shares"}, stateFile(cfg, "shares.json")))
		}
		if cfg.Privacy.Addresses == "pseudonymize" {
			out = append(out, settings("The keys of the pseudonyms (today's, and the one repeat offenders are kept under)", []string{"privacy"}, stateFile(cfg, "privacy-key.json")))
		}
		counters := func(what, redisKey, note string) api.Storage {
			s := api.Storage{What: what, Where: "memory", Note: note}
			if redis {
				s.Where, s.Detail = "memory+redis", key(redisKey)
				s.Note = "each worker's own, shared every cluster.sync"
			}
			return s
		}
		out = append(out,
			counters("Client counters and reputation", "clients", "this worker's own"),
			counters("Swarms and networks", "swarms, "+prefix+"networks", "this worker's own"),
			counters("Correlation counts", "correlations", "this worker's own"),
		)
		ev := api.Storage{What: "Decisions (event log)", Where: "memory", Detail: "the last events.ring", Note: "events.path is empty"}
		if f := cfg.Events.File(); f != "" {
			ev = api.Storage{What: ev.What, Where: "file", Detail: f}
		}
		if redis {
			ev.Where += "+redis"
			ev.Detail = file(ev.Detail, key("events")+" (the last cluster.redis.events)")
		}
		out = append(out, ev)
		if cfg.Stats.Retention > 0 {
			days := api.Storage{What: "Stats of past days", Where: "memory", Note: "set stats.history_dir or state.bans_file"}
			if d := historyDir(cfg); d != "" {
				days = api.Storage{What: days.What, Where: "file", Detail: d}
			}
			if redis {
				days = api.Storage{What: days.What, Where: "redis", Detail: key("stats-days")}
			}
			out = append(out, days)
			recent := api.Storage{What: "Stats of the retention period, by minute", Where: "memory", Note: "rebuilt at the start from the event log, as far as it reaches"}
			if redis {
				recent = api.Storage{What: recent.What, Where: "memory+redis", Detail: key("stats-minute:<minute>"),
					Note: "each closed minute, for the retention period: a worker that replaces another starts with them"}
			}
			out = append(out, recent)
		}
		traffic := api.Storage{What: "What each host's traffic looks like (learned)", Where: "memory", Note: "relearned from the event log at the start, as far as it reaches"}
		if f := trafficFile(cfg); f != "" {
			traffic = api.Storage{What: traffic.What, Where: "file", Detail: f}
		}
		if redis {
			traffic.Where += "+redis"
			traffic.Detail = file(traffic.Detail, key(trafficKey))
		}
		out = append(out, traffic)
		ledger := api.Storage{What: "What the rules in shadow would have done enforced (a week)", Where: "memory", Note: "counted again from the event log at the start, as far as it reaches"}
		if f := rolloutFile(cfg); f != "" {
			ledger = api.Storage{What: ledger.What, Where: "file", Detail: f}
		}
		if redis {
			ledger.Where += "+redis"
			ledger.Detail = file(ledger.Detail, key(rolloutKey))
		}
		out = append(out, ledger)
		attacks := api.Storage{What: "The attacks, under way and ended (a week)", Where: "memory", Note: "gathered again from the event log at the start, as far as it reaches"}
		if f := attacksFile(cfg); f != "" {
			attacks = api.Storage{What: attacks.What, Where: "file", Detail: f}
		}
		if redis {
			attacks.Where += "+redis"
			attacks.Detail = file(attacks.Detail, key(attacksKey))
		}
		out = append(out, attacks)
		if len(cfg.OpenAPI.APIs) > 0 {
			learned := api.Storage{What: "What the APIs' clients use (learned)", Where: "memory", Note: "lost on restart"}
			if d := stateFile(cfg, "openapi-learned"); d != "" {
				learned = api.Storage{What: learned.What, Where: "file", Detail: d}
			}
			if redis {
				learned = api.Storage{What: learned.What, Where: "redis", Detail: key("openapi:learned")}
			}
			out = append(out, learned)
		}
		uploads := api.Storage{What: "Uploaded Sigma rules and policies", Where: "file", Detail: file(cfg.Sigma.CustomDir, cfg.CustomPolicies())}
		if uploads.Detail == "" {
			uploads = api.Storage{What: uploads.What, Where: "none", Note: "set sigma.custom_dir to upload rules"}
		}
		if redis {
			uploads.Where += "+redis"
			uploads.Detail = file(uploads.Detail, key("sigma:custom", "policy:custom"))
		}
		out = append(out, uploads)
		keys := api.Storage{What: "Keys (challenge, dashboard sign-in)", Where: "file",
			Detail: file(cfg.Challenge.KeyFile, map[bool]string{true: filepath.Join(dataDir, "dashboard.key")}[dataDir != ""])}
		if keys.Detail == "" {
			keys = api.Storage{What: keys.What, Where: "memory", Note: "new on every start: clearances and sign-ins end"}
		}
		if redis {
			keys = api.Storage{What: keys.What, Where: "redis", Detail: key("challenge-key", "dashboard-key"), Note: "and written to the files, if set"}
		}
		out = append(out, keys)
		if d := cfg.LogSpoolDir(); d != "" && len(cfg.Logging.Outputs) > 0 {
			out = append(out, api.Storage{What: "Log records not yet delivered", Where: "file", Detail: d})
		}
		return out
	}
}

// lookupsOn reports whether tempeh.yaml turns on any service's lookups.
func lookupsOn(cfg *config.Config) bool {
	for _, l := range cfg.Lookups {
		if l.Enabled {
			return true
		}
	}
	return false
}
