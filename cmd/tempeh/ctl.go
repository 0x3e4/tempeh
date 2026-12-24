package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/explain"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/openapi"
	"github.com/0x3e4/tempeh/internal/state"
)

const ctlUsage = `Usage: tempeh ctl [-url URL] [-token T] [-json] <command> [args]

Commands:
  status                          counters and loaded rules
  proof forget <proxy>            forget that a CDN's proof (proxy_proof) was
                                  seen: every worker takes its word without
                                  the proof again, until one sees it
  rules [-source policy|sigma] [-hits]
                                  rules with hit counters
  rule <id> -mode enforce|shadow|off|default
                                  change a rule's mode at runtime (persisted)
  except <id> -when CEL [-note text] [-test | -rm]
                                  where a rule is wrong: take its matches there (rule_exceptions)
  reload                          reload policies and Sigma rules from disk
  logs test                       send every log output (logging.outputs) a
                                  test record and say whether it arrived
  sigma ls                        rules uploaded at runtime
  sigma test <rule.yml> [-samples 20] [-since 24h]
                                  what a rule would match in recent traffic,
                                  or in the event logs of the last -since
  sigma add <rule.yml> [-mode shadow|enforce|off|rule]
                                  upload and activate a rule (default: shadow);
                                  "-" reads the rule from stdin
  sigma rm <rule-id>              delete an uploaded rule
  sigma sync                      fetch the newest SigmaHQ rules now (sigma.sync)
  stats [-window 1h|all] [-top 10]
                                  traffic summary and top-N tables
  bypass                          list the bypasses in effect
  rule-sources                    the rules subscribed to (rule_sources), and the
                                  changes to enforced ones that wait
  rule-sources add tempeh|community|<name> -url <url> -key <key> [-packs a,b] [-trust review|full]
                                  subscribe; tempeh's own rules and the community's
                                  need no -url and -key; written into tempeh.yaml
  rule-sources add <name> -join <code>
                                  take the rules of another tempeh of yours, with
                                  the connection code its rule-hub gave
  rule-sources rm|sync <name>     end a subscription, or look at it now
  rule-sources diff|take|keep <rule-id>
                                  a change that waits: show it, take it, or keep
                                  the rule as it is
  rule-sources send <name> <rule-id> [-note text] [-yes]
                                  a rule of your own to a rule hub, which may take
                                  it; without -yes only shows what would be sent
  contribute <rule-id>            a rule of your own as a file for the community,
                                  and the address that opens it at GitHub for a
                                  pull request; sends nothing
  edge-push                       the bans a list at the CDN would hold (edge_push),
                                  those held back and why, and how the list is
  edge-push sync                  look at the CDN's list now
  rule-hub                        the rules shared with your other tempehs
                                  (rule_hub), and which of them have them
  rule-hub on -host <name> [-packs a,b] [-inbox] | off
                                  share them, or stop; -inbox takes rules from
                                  them too; written into tempeh.yaml
  rule-hub add|rm <node>          a connection code for another tempeh, or take
                                  its code back
  rule-hub show|take|reject <id>  a rule one of them sent, which waits
  bypass all|<host> -for 1h [-reason text]
                                  stop enforcing for a while, at most 24h
  bypass off all|<host>           enforce again
  attack all|<host> -for 1h [-reason text]
                                  challenge everyone for a while, at most 24h
  attack off all|<host>           stop that
  wait all|<host> -for 1h [-reason text] [-active 300] [-per-minute 60] [-queue fifo|random|reject] [-json-wait on|off]
                                  open the waiting room for a while, at most 24h;
                                  -active: the visitors it takes at once,
                                  -per-minute: those it lets in a minute,
                                  -queue: in turn, by lot or none, -json-wait:
                                  apps asking JSON wait too, written into
                                  tempeh.yaml
  wait off all|<host>             close it
  room-events                     the waiting rooms set for a time (events)
  room-events set <name> -host <host> -start <time> -end <time> [-prequeue 30m] [-shuffle] [-active 500] [-per-minute 100] [-queue fifo|random|reject] [-room <name>]
                                  set one, or change the one of that name: from
                                  -start less -prequeue to -end the host's room
                                  (with -room, that one of waiting_room.rooms)
                                  is open; times as 2026-12-24T18:00:00+01:00;
                                  -shuffle draws the pre-queue's order at the
                                  start; written into tempeh.yaml
  room-events off <name>          take one out
  room-paths                      the rooms for some paths, and those that never wait
  room-paths set <name> -host <host> -paths /checkout/**,/cart [-always] [-active 200] [-per-minute 30] [-queue fifo|random|reject] [-json-wait on|off]
                                  set one, or change the one of that name where
                                  it stands (the first of a host's that holds
                                  a path takes it); -always: open all the time,
                                  for a host name; written into tempeh.yaml
  room-paths off <name>           take one out (not while an event names it)
  room-paths except <path>...|-none
                                  the paths that never wait, every host's,
                                  matched only as written
  network                         what the upstream is told (country, True-Client-IP,
                                  pseudo IPv4) and whether gRPC passes, for every
                                  host and each of its own, and how tempeh listens
  network set all|<host> [-grpc on|off] [-country-header <name>|off] [-true-client-ip on|off] [-pseudo-ipv4 off|add|overwrite]
                                  change it, for every host or one (name or
                                  *.domain; inherit: every host's); written
                                  into tempeh.yaml
  network off <host>              take a host's own entry out
  hosts                           the names served: hosts from tempeh.yaml
                                  and those added at runtime
  hosts add <name...>             serve these too (a host name or *.domain);
                                  from an empty list, only the listed are
                                  served from then on
  hosts rm <name>                 stop serving a name added at runtime
  routes                          where hosts go: the main upstream, or a
                                  route of their own (an external service)
  routes add <host> <upstream> [-host upstream|<name>] [-tls-verify full|ignore_expiry|off] [-sni-from-host]
                                  send a host (or *.domain) to an upstream of
                                  its own; -host upstream sends it the
                                  upstream's name instead of the visitor's
  routes rm <host>                remove a route added at runtime
  servers                         the upstream addresses drained or in
                                  maintenance
  servers drain|maintenance <address> [-reason text] [-for 2h] [-force]
                                  drain: no new requests but those of visitors
                                  stuck to it; maintenance: none at all; on
                                  every worker, in every upstream that has it
  servers ready <address>         let it take requests again
  cache                           what the cache keeps on this worker, and the
                                  purges of the last hour
  cache purge <host>|all [<path prefix>]
                                  drop what every worker's cache keeps of a
                                  host, or of the paths under a prefix there
  tokens                          the API tokens made with a role
  tokens add <name> -role viewer|operator|admin [-ttl 90d]
                                  make one; it is shown once, here
  tokens rm <id>                  take a token back
  bots                            what happens to the bots of each category
  bots <category> allow|verified|challenge|block|rules
                                  allow verified bots, allow only verified
                                  ones, challenge or block them all, or leave
                                  the category to the rules again
  bots known                      the bots tempeh recognizes by name
  blocklist                       what "tempeh enforce" drops in the kernel
  unblock <ip|prefix>             let a client start over: off the kernel
                                  blocklist, reputation reset, the bans
                                  tempeh made for it lifted
  openapi                         the APIs checked against their OpenAPI
                                  documents, and where each document was found
  openapi <api> [-draft]          the endpoints learned from its traffic, the
                                  ones its document lacks marked; -draft prints
                                  them as an OpenAPI 3.1 document
  bans                            list active bans
  swarms [-host h] [-top 20] [-all]
                                  the swarms of the last minute with the most
                                  clients, as the worker answering counts them
  attacks [-host h] [-kind k] [-all] [id]
                                  the attacks under way and ended this week,
                                  in the order they matter; one at length
  ban <ip|cidr|ja4|swarm[@host]> [-ttl 1h] [-reason text]
                                  ban a client identity, or a swarm on one
                                  host or on all of them
  unban <ban-id>                  remove a ban
  forgive <ip>                    clear a client's reputation, kernel block and repeat-offender bans
  allow <ip>                      let an address past every rule, for good
  events [-n 20] [-action allow|challenge|tarpit|block|shadow] [-ip IP|CIDR] [-rule ID] [-q text]
         [-category C] [-status 4xx] [-mcp CALL] [-bot NAME [-verified yes|no|unverifiable]]
         [-api NAME [-op OPERATION|unknown]] [-backend NAME|-] [-older [-cursor C]]
                                  recent decisions, newest first; -older: older than those in memory, from events.history
  audit [-since 24h] [-kind change|sign-in|refused|automatic|view] [-actor NAME] [-action ROUTE] [-q text] [-n 50] [-offset N]
                                  who changed what, signed in, was refused, and what tempeh did itself (admin token)
  backup ls | create [name] | show <id> | restore <id> [-at A] [-passphrase-file F] <section>...|all
         | export <id> [-o file] [-secrets [-passphrase-file F]] | import <file> | rm <id>
                                  snapshots of tempeh.yaml and the added rules; show sets one
                                  against the setup now, restore puts sections back (admin token)
  why <request-id>                explain one decision
  share <request-id> [-ttl 24h] [-views 1] [-detail summary|technical] [-note text]
                                  a link that shows the decision to someone
                                  without the dashboard; -views 0 lets it be
                                  opened until it expires
  share -ip IP|-asn N|-country CC|-host H|-path P|-rule ID|-q text|-mcp CALL|-bot NAME|-api NAME|-backend NAME [-action block] [...]
                                  one link to several decisions, the newest
                                  that match, as one report
  shares                          the shared links that still work
  shares rm <id>                  withdraw a link
  client <ip>                     behaviour counters of a client

Environment: TEMPEH_ADMIN_URL (default http://127.0.0.1:9000),
TEMPEH_ADMIN_TOKEN or TEMPEH_ADMIN_TOKEN_FILE.
`

type ctl struct {
	base    string
	token   string
	json    bool
	timeout time.Duration // per request; default 30s
}

func cmdCtl(args []string) error {
	fs := flag.NewFlagSet("ctl", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, ctlUsage) }
	base := fs.String("url", envOr("TEMPEH_ADMIN_URL", "http://127.0.0.1:9000"), "admin API URL")
	token := fs.String("token", os.Getenv("TEMPEH_ADMIN_TOKEN"), "admin token")
	tokenFile := fs.String("token-file", envOr("TEMPEH_ADMIN_TOKEN_FILE", "/data/admin.token"), "file containing the admin token")
	asJSON := fs.Bool("json", false, "print raw JSON")
	fs.Parse(args)
	if fs.NArg() == 0 || fs.Arg(0) == "help" {
		fs.Usage()
		return nil
	}
	c := &ctl{base: strings.TrimRight(*base, "/"), token: *token, json: *asJSON}
	if c.token == "" {
		if data, err := os.ReadFile(*tokenFile); err == nil {
			c.token = strings.TrimSpace(string(data))
		}
	}
	cmd, rest := fs.Arg(0), fs.Args()[1:]
	switch cmd {
	case "status":
		return c.status()
	case "rules":
		return c.rules(rest)
	case "reload":
		return c.reload()
	case "logs":
		return c.logs(rest)
	case "bans":
		return c.bans()
	case "ban":
		return c.ban(rest)
	case "bypass":
		return c.bypass(rest, "")
	case "attack":
		return c.bypass(rest, state.ModeAttack)
	case "wait":
		return c.bypass(rest, state.ModeWait)
	case "room-events":
		return c.roomEvents(rest)
	case "room-paths":
		return c.roomPaths(rest)
	case "network":
		return c.network(rest)
	case "hosts":
		return c.hosts(rest)
	case "routes":
		return c.routes(rest)
	case "backends":
		return c.backends(rest)
	case "servers":
		return c.servers(rest)
	case "cache":
		return c.cache(rest)
	case "tokens":
		return c.tokens(rest)
	case "bots":
		return c.bots(rest)
	case "swarms":
		return c.swarms(rest)
	case "attacks":
		return c.attacks(rest)
	case "openapi":
		return c.openapi(rest)
	case "proof":
		return c.proof(rest)
	case "forgive", "allow":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl %s <ip>", cmd)
		}
		return c.do("POST", "/v1/clients/"+url.PathEscape(rest[0])+"/"+cmd, nil, nil)
	case "unban":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl unban <ban-id>")
		}
		if err := c.do("DELETE", "/v1/bans/"+url.PathEscape(rest[0]), nil, nil); err != nil {
			return err
		}
		c.edgeHint(false)
		return nil
	case "events":
		return c.events(rest)
	case "audit":
		return c.audit(rest)
	case "backup":
		return c.backup(rest)
	case "why":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl why <request-id>")
		}
		return c.why(rest[0])
	case "share":
		return c.share(rest)
	case "shares":
		return c.shares(rest)
	case "except":
		return c.except(rest)
	case "rule":
		return c.ruleMode(rest)
	case "sigma":
		return c.sigma(rest)
	case "edge-push":
		return c.edgePush(rest)
	case "rule-sources":
		return c.ruleSources(rest)
	case "contribute":
		return c.contribute(rest)
	case "rule-hub":
		return c.ruleHub(rest)
	case "stats":
		return c.stats(rest)
	case "blocklist":
		return c.blocklist()
	case "unblock":
		return c.unblock(rest)
	case "client":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl client <ip>")
		}
		var st state.Stats
		return c.get("/v1/clients/"+url.PathEscape(rest[0]), &st, func() {
			fmt.Printf("rate_1m=%d errors_1m=%d not_found_1m=%d distinct_paths_1m=%d penalty=%.1f\n",
				st.Rate1m, st.Errors1m, st.NotFound1m, st.DistinctPaths1m, st.Penalty)
		})
	}
	fs.Usage()
	return fmt.Errorf("unknown ctl command %q", cmd)
}

func cmdHealth() error {
	u := strings.TrimRight(envOr("TEMPEH_ADMIN_URL", "http://127.0.0.1:9000"), "/") + "/healthz"
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(u)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// do performs an API call and decodes the JSON response into out.
func (c *ctl) do(method, path string, body, out any) error {
	var rd io.Reader
	ctype := "application/json"
	switch b := body.(type) {
	case nil:
	case []byte: // sent as is (Sigma YAML)
		rd, ctype = bytes.NewReader(b), "application/yaml"
	default:
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", ctype)
	timeout := c.timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if c.json {
		os.Stdout.Write(data)
		return nil
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *ctl) get(path string, out any, print func()) error {
	if err := c.do("GET", path, nil, out); err != nil {
		return err
	}
	if !c.json {
		print()
	}
	return nil
}

func table() *tabwriter.Writer { return tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0) }

// proofLine says what a named proxy's requests proved (proxy_proof).
func proofLine(p edge.ProofStatus) string {
	if p.Header == "" {
		return fmt.Sprintf("proxy %s: no proxy_proof, its ranges alone are trusted", clean(p.Proxy))
	}
	mode := "counted, not required"
	switch {
	case p.Require && p.Armed:
		mode = "required"
	case p.Require:
		mode = "required once seen"
	}
	line := fmt.Sprintf("proxy %s proof (%s): %s; %d ok, %d missing, %d wrong", clean(p.Proxy), clean(p.Header), mode, p.OK, p.Missing, p.Wrong)
	if !p.SeenSince.IsZero() {
		line += ", seen since " + p.SeenSince.Local().Format("2006-01-02 15:04") + " (kept)"
	}
	return line
}

// proof forgets what was kept of a named proxy's proof: its word is taken
// without it again, on every worker, until one sees it.
func (c *ctl) proof(args []string) error {
	if len(args) != 2 || args[0] != "forget" {
		return fmt.Errorf("usage: tempeh ctl proof forget <proxy>")
	}
	return c.do("DELETE", "/v1/proxy_proof/"+url.PathEscape(args[1])+"/seen", nil, nil)
}

func (c *ctl) status() error {
	var st api.Status
	return c.get("/v1/status", &st, func() {
		fmt.Printf("version %s, uptime %s, %d tracked clients, %d bans, thresholds challenge=%d tarpit=%d block=%d\n",
			clean(st.Version), st.Uptime, st.Clients, st.Bans, st.Threshold.Challenge, st.Threshold.Tarpit, st.Threshold.Block)
		if len(st.Nodes) > 0 {
			var ws []string
			for _, n := range st.Nodes {
				name, state := n.Name, "unknown"
				if name == "" {
					name = "(unnamed)"
				}
				switch {
				case n.Self:
					state = "this one"
				case n.Up != nil && *n.Up:
					state = "running"
				case n.Up != nil:
					state = "stopped"
				}
				ws = append(ws, clean(name)+" ("+state+")")
			}
			fmt.Printf("workers: %s; the counters below are this worker's\n", strings.Join(ws, ", "))
		}
		if s := st.SigmaSync; s != nil {
			line := "sigma sync: never ran"
			if s.Version != "" {
				line = fmt.Sprintf("sigma sync: set %s, %d rules", clean(s.Version), s.Rules)
			}
			if !s.Checked.IsZero() {
				line += ", checked " + s.Checked.Local().Format("2006-01-02 15:04")
			}
			if !s.Next.IsZero() {
				line += ", next " + s.Next.Local().Format("15:04")
			}
			if s.Error != "" {
				line += "; last check failed: " + clean(s.Error)
			}
			fmt.Println(line)
		}
		for _, p := range st.ProxyProof {
			fmt.Println(proofLine(p))
		}
		for _, l := range st.ProxyLists {
			line := fmt.Sprintf("proxy %s address list: %d built in, %d fetched", clean(l.Proxy), l.BuiltIn, l.Fetched)
			if !l.Updated.IsZero() {
				line += ", " + l.Updated.Local().Format("2006-01-02 15:04")
			}
			if l.Failed != "" {
				line += "; last download not taken: " + clean(l.Failed)
			}
			fmt.Println(line)
		}
		if e := st.EdgePush; e != nil {
			fmt.Println(edgePushLine(e))
			for _, l := range edgePushNotes(e) {
				fmt.Println("  " + l)
			}
		}
		if b := st.BotLists; b != nil {
			line := fmt.Sprintf("bot address lists: %d of %d loaded", b.Loaded, b.Sources)
			if !b.Updated.IsZero() {
				line += ", newest " + b.Updated.Local().Format("2006-01-02 15:04")
			}
			fmt.Println(line)
			for _, f := range b.Failed {
				fmt.Println("  last download failed: " + clean(f))
			}
		}
		for _, o := range st.LogOutputs {
			printLogOutput(os.Stdout, o)
		}
		fmt.Println()
		w := table()
		for _, k := range []string{"requests", "allowed", "challenged", "solved", "tarpitted", "blocked", "ban_hits", "shadow_blocks", "engine_errors", "upstream_errs"} {
			fmt.Fprintf(w, "%s\t%d\n", k, st.Counters[k])
		}
		w.Flush()
		fmt.Println()
		keys := make([]string, 0, len(st.Rules))
		for k := range st.Rules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		w = table()
		fmt.Fprintln(w, "RULES\tCOUNT")
		for _, k := range keys {
			fmt.Fprintf(w, "%s\t%d\n", k, st.Rules[k])
		}
		w.Flush()
		if st.Privacy != "" {
			fmt.Println("client addresses: " + clean(st.Privacy))
		}
		switch {
		case st.History != "":
			fmt.Println("older decisions: read back from " + clean(st.History))
		case st.HistoryOff != "":
			fmt.Println("older decisions: OFF, " + clean(st.HistoryOff) + " (events.history; fix it and restart)")
		}
		if len(st.Upstreams) > 0 {
			fmt.Println()
			w = table()
			fmt.Fprintln(w, "UPSTREAM FOR\tADDRESS\tWEIGHT\tHEALTH CHECK\tSTATE")
			for _, u := range st.Upstreams {
				host, weight, check, state := cmp.Or(u.Host, "every other host"), strconv.Itoa(u.Weight), "none", "in use"
				switch {
				case u.Backend != "":
					host = "backend " + u.Backend
				case u.Route != "":
					host += " (" + u.Route + ")"
				}
				if u.Backup {
					weight = "backup"
				}
				if u.Checked {
					check = "fails"
					if u.Healthy {
						check = "passes"
					}
				}
				if u.Warming > 0 {
					state += fmt.Sprintf(", warming up (%d%%)", u.Warming)
				}
				if u.InFlight > 0 {
					state += fmt.Sprintf(", %d in flight", u.InFlight)
				}
				if !u.Up {
					state = "left out"
					if u.Why != "" {
						state += ": " + u.Why
					}
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", clean(host), clean(u.URL), weight, check, clean(state))
			}
			w.Flush()
		}
		if len(st.Storage) > 0 {
			fmt.Println()
			w = table()
			fmt.Fprintln(w, "DATA\tKEPT IN\tPATH OR KEY")
			for _, s := range st.Storage {
				where := s.Where
				if s.Note != "" {
					where += " (" + s.Note + ")"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\n", s.What, where, s.Detail)
			}
			w.Flush()
		}
	})
}

func (c *ctl) rules(args []string) error {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	source := fs.String("source", "", "policy or sigma")
	hitsOnly := fs.Bool("hits", false, "only rules that matched at least once")
	fs.Parse(args)
	var rules []api.RuleView
	return c.get("/v1/rules?source="+url.QueryEscape(*source), &rules, func() {
		sort.SliceStable(rules, func(i, j int) bool { return rules[i].Hits > rules[j].Hits })
		w := table()
		fmt.Fprintln(w, "HITS\tSOURCE\tMODE\tACTION\tSCORE\tIF ENFORCED\tID\tTITLE")
		for _, r := range rules {
			if *hitsOnly && r.Hits == 0 {
				continue
			}
			// A rule in shadow: what it would have done enforced this week.
			verdict := "-"
			if r.IfEnforced != nil {
				verdict = strings.ReplaceAll(r.IfEnforced.Verdict, "_", " ")
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.Hits, r.Source, r.Mode, r.Action, r.Score, verdict, short(r.ID, 36), short(r.Title, 60))
		}
		w.Flush()
		// The rules with exceptions (rule_exceptions), and the matches
		// those took on this worker.
		for _, r := range rules {
			if len(r.Exceptions) == 0 || *hitsOnly && r.Hits == 0 && r.Excepted == 0 {
				continue
			}
			fmt.Printf("\n%s: %d matches excepted\n", short(r.ID, 36), r.Excepted)
			for _, e := range r.Exceptions {
				if e.Note != "" {
					fmt.Printf("  except %s (%s)\n", clean(e.When), clean(e.Note))
				} else {
					fmt.Printf("  except %s\n", clean(e.When))
				}
			}
		}
	})
}

func (c *ctl) reload() error {
	var res api.ReloadResult
	if err := c.do("POST", "/v1/reload", nil, &res); err != nil || c.json {
		return err
	}
	fmt.Printf("loaded %d policy rules, %d Sigma rules (%d skipped)\n", res.Policies, res.Sigma, res.SigmaSkipped)
	for _, e := range res.Errors {
		fmt.Println("  policy error:", e)
	}
	for _, f := range res.SigmaFailed {
		fmt.Printf("  sigma failed: %s: %s\n", f.File, f.Reason)
	}
	for _, w := range res.Warnings {
		fmt.Println("  warning:", w)
	}
	for _, what := range res.Restart {
		fmt.Printf("  changed, but needs a restart: %s\n", what)
	}
	return nil
}

// logs runs "tempeh ctl logs test": a test record to every log output.
func (c *ctl) logs(args []string) error {
	if len(args) != 1 || args[0] != "test" {
		return fmt.Errorf("usage: tempeh ctl logs test")
	}
	var out []logship.OutputStatus
	if err := c.do("POST", "/v1/logs/test", nil, &out); err != nil || c.json {
		return err
	}
	failed := false
	for _, o := range out {
		printLogOutput(os.Stdout, o)
		failed = failed || o.State != "up"
	}
	if failed {
		return fmt.Errorf("not every log output took the test record (message %q)", logship.TestMessage)
	}
	fmt.Printf("look for %q in your log system\n", logship.TestMessage)
	return nil
}

// printLogOutput says how a log output is doing, on one line, with its last
// error on the next.
func printLogOutput(w io.Writer, o logship.OutputStatus) {
	state := map[string]string{"up": "delivering", "down": "FAILING", "waiting": "nothing delivered yet"}[o.State]
	fmt.Fprintf(w, "log output %s (%s %s, streams %s", clean(o.Name), clean(o.Type), clean(o.URL), clean(strings.Join(o.Streams, " ")))
	if o.Events != "" {
		fmt.Fprintf(w, ", events %s", clean(o.Events))
	}
	fmt.Fprintf(w, "): %s; sent %d, failed %d, dropped %d", state, o.Sent, o.Failed, o.Dropped)
	if o.SpoolMB > 0 {
		fmt.Fprintf(w, "; spool %d waiting, %.1f of %d MB", o.Spooled, float64(o.SpoolBytes)/(1<<20), o.SpoolMB)
	}
	fmt.Fprintln(w)
	if o.LastError != "" {
		fmt.Fprintf(w, "  last error %s: %s\n", o.LastErrorAt.Local().Format(time.DateTime), clean(o.LastError))
	}
}

func (c *ctl) bans() error {
	var bans []state.Ban
	return c.get("/v1/bans", &bans, func() {
		w := table()
		fmt.Fprintln(w, "ID\tKIND\tVALUE\tCOUNTRY\tEXPIRES\tHITS\tREASON")
		for _, b := range bans {
			exp := "never"
			if !b.Expires.IsZero() {
				exp = time.Until(b.Expires).Round(time.Second).String()
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", b.ID, b.Kind, clean(b.Value), cmp.Or(clean(b.Country), "-"), exp, b.Hits, clean(b.Reason))
		}
		w.Flush()
	})
}

// swarmBan is a swarm id, optionally with @host. JA4 fingerprints have
// underscores, so they never look like one.
var swarmBan = regexp.MustCompile(`^[0-9a-fA-F]{12}(@|$)`)

// ja4Ban is a JA4 as tempeh shows it (the client picks its protocol's two
// characters, so they may be capitals), or the 32 digits of a JA3, which a
// proxy may send in its place (ja4_header).
var ja4Ban = regexp.MustCompile(`^([0-9A-Za-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}|[0-9a-f]{32})$`)

// banKind is the kind of ban a value names. What is none of them (an address
// with a typo) is refused, not banned as a fingerprint nobody has.
func banKind(value string) (string, error) {
	if _, err := netip.ParseAddr(value); err == nil {
		return "ip", nil
	}
	if _, err := netip.ParsePrefix(value); err == nil {
		return "cidr", nil
	}
	switch {
	case swarmBan.MatchString(value):
		return "swarm", nil
	case ja4Ban.MatchString(value):
		return "ja4", nil
	}
	return "", fmt.Errorf("%q is no address, no range (192.0.2.0/24), no JA4 (t13d1516h2_8daaf6152771_02713d6af862) and no swarm id", value)
}

func (c *ctl) ban(args []string) error {
	// Allow flags before or after the value: "ban 1.2.3.4 -ttl 1h".
	value, args := splitArg(args)
	fs := flag.NewFlagSet("ban", flag.ExitOnError)
	ttl := fs.String("ttl", "", "duration, e.g. 30m or 24h (default: permanent)")
	reason := fs.String("reason", "", "free text")
	fs.Parse(args)
	if value == "" {
		value = fs.Arg(0)
	}
	if value == "" {
		return fmt.Errorf("usage: tempeh ctl ban <ip|cidr|ja4|swarm[@host]> [-ttl 1h] [-reason text]")
	}
	kind, err := banKind(value)
	if err != nil {
		return err
	}
	var ban state.Ban
	if err := c.do("POST", "/v1/bans", api.BanRequest{Kind: kind, Value: value, Reason: *reason, TTL: *ttl}, &ban); err != nil || c.json {
		return err
	}
	fmt.Printf("banned %s %s (id %s)\n", ban.Kind, ban.Value, ban.ID)
	return nil
}

// unblock takes a client off the kernel's list, and lets it start over.
func (c *ctl) unblock(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: tempeh ctl unblock <ip|prefix>")
	}
	p := args[0]
	if !strings.Contains(p, "/") { // a bare address: its kernel prefix
		if a, err := netip.ParseAddr(p); err == nil {
			p = state.KernelPrefix(a).String()
		}
	}
	if err := c.do("DELETE", "/v1/blocklist?prefix="+url.QueryEscape(p), nil, nil); err != nil {
		return err
	}
	fmt.Println("unblocked", p+": its reputation is reset, and the bans tempeh made for it are lifted")
	c.stillBanned(p)
	c.edgeHint(false)
	return nil
}

// stillBanned names the bans that go on refusing p after it was unblocked:
// those a person made. That they cannot be had is no failure.
func (c *ctl) stillBanned(p string) {
	of, err := netip.ParsePrefix(p)
	var bans []state.Ban
	if err != nil || c.json || c.do("GET", "/v1/bans", nil, &bans) != nil {
		return
	}
	for _, b := range bans {
		if in, ok := b.Prefix(); ok && in.Overlaps(of) {
			fmt.Printf("still banned: %s, %s (tempeh ctl unban %s)\n", clean(b.Value), cmp.Or(clean(b.Reason), "no reason given"), b.ID)
		}
	}
}

// bypass lists, starts and ends bypasses. Decisions go on being recorded as
// what they would have been.
func (c *ctl) bypass(args []string, mode string) error {
	if len(args) == 0 {
		var list []state.Bypass
		if err := c.do("GET", "/v1/bypass", nil, &list); err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("no bypass in effect: tempeh is enforcing")
		}
		for _, b := range list {
			what := bypassWhat(b.Mode)
			fmt.Printf("%s %s until %s, by %s, %s\n", what, clean(b.Host), b.Until.Local().Format(time.DateTime), clean(b.By), clean(b.Reason))
		}
		return nil
	}
	if args[0] == "off" {
		if len(args) != 2 {
			return fmt.Errorf("usage: tempeh ctl bypass|attack|wait off all|<host>")
		}
		return c.do("DELETE", "/v1/bypass/"+url.PathEscape(args[1]), nil, nil)
	}
	host, args := args[0], args[1:]
	fs := flag.NewFlagSet("bypass", flag.ExitOnError)
	ttl := fs.String("for", "", "duration, e.g. 30m, at most 24h")
	reason := fs.String("reason", "", "free text")
	active, perMin, queue, jsonWait := 0, -1, "", ""
	if mode == state.ModeWait {
		fs.StringVar(&queue, "queue", "", "how those who wait get in: fifo, random (by lot) or reject (no queue), written into waiting_room in tempeh.yaml")
		fs.StringVar(&jsonWait, "json-wait", "", "on: a client asking for JSON waits with a ticket and is told where it stands; off: it is turned away (written into waiting_room in tempeh.yaml)")
		fs.IntVar(&active, "active", 0, "visitors the host takes at once, written into waiting_room in tempeh.yaml (all: every host's)")
		fs.IntVar(&perMin, "per-minute", -1, "visitors let in a minute at most, written into waiting_room in tempeh.yaml (0: no bound)")
	}
	fs.Parse(args)
	if *ttl == "" {
		if mode == state.ModeWait {
			return fmt.Errorf("usage: tempeh ctl wait all|<host> -for 1h [-reason text] [-active 300] [-per-minute 60] [-queue fifo|random|reject] [-json-wait on|off]")
		}
		return fmt.Errorf("usage: tempeh ctl bypass|attack|wait all|<host> -for 1h [-reason text]")
	}
	if active > 0 || perMin >= 0 || queue != "" || jsonWait != "" {
		// The room's time is checked here first: a number written and a
		// room that does not open would be half of what was asked.
		if d, err := time.ParseDuration(*ttl); err != nil || d < time.Minute || d > 24*time.Hour {
			return fmt.Errorf("-for: from 1m to 24h, such as 2h")
		}
		set := api.RoomSettings{Host: host, Active: active, Queue: queue}
		switch jsonWait {
		case "":
		case "on", "off":
			on := jsonWait == "on"
			set.JSON = &on
		default:
			return fmt.Errorf("-json-wait: on or off")
		}
		if perMin >= 0 {
			v := perMin
			if every := host == "all" || host == "*"; v == 0 && !every {
				v = -1 // a host's own "no bound", not every host's pace
			}
			set.NewPerMinute = &v
		}
		if err := c.do("PUT", "/v1/rooms/settings", set, nil); err != nil {
			return err
		}
		if active > 0 {
			fmt.Printf("%s takes %d visitors at once\n", host, active)
		}
		if perMin >= 0 {
			fmt.Printf("%s lets in %d visitors a minute at most (0: no bound)\n", host, perMin)
		}
		if queue != "" {
			fmt.Printf("%s lets those who wait in: %s\n", host, queue)
		}
	}
	var b state.Bypass
	if err := c.do("POST", "/v1/bypass", api.BypassRequest{Host: host, Mode: mode, TTL: *ttl, Reason: *reason}, &b); err != nil {
		return err
	}
	what := bypassWhat(mode)
	fmt.Printf("%s %s until %s\n", what, b.Host, b.Until.Local().Format(time.DateTime))
	if mode == "" && b.Host == state.AllHosts {
		c.edgeHint(true)
	}
	return nil
}

func (c *ctl) hosts(args []string) error {
	var rep api.HostsReport
	switch {
	case len(args) == 0:
		return c.get("/v1/hosts", &rep, func() { printHosts(os.Stdout, &rep) })
	case args[0] == "add" && len(args) > 1:
		if err := c.do("POST", "/v1/hosts", api.HostsRequest{Names: args[1:]}, &rep); err != nil {
			return err
		}
		printHosts(os.Stdout, &rep)
		return nil
	case args[0] == "rm" && len(args) == 2:
		return c.do("DELETE", "/v1/hosts/"+url.PathEscape(args[1]), nil, nil)
	}
	return fmt.Errorf("usage: tempeh ctl hosts [add <name...> | rm <name>]")
}

func (c *ctl) routes(args []string) error {
	if handled, err := c.routesEditor(args); handled {
		return err
	}
	var rep api.RoutesReport
	switch {
	case len(args) == 0:
		return c.get("/v1/routes", &rep, func() { printRoutes(os.Stdout, &rep) })
	case args[0] == "add" && len(args) >= 3:
		fs := flag.NewFlagSet("routes add", flag.ExitOnError)
		host := fs.String("host", "", "the Host the upstream gets: upstream (its own name) or a name; default the visitor's")
		verify := fs.String("tls-verify", "", "full, ignore_expiry or off; default upstream_tls_verify")
		sni := fs.Bool("sni-from-host", false, "name the site in the TLS handshake to an https upstream")
		fs.Parse(args[3:])
		req := api.RouteRequest{Host: args[1], Upstream: args[2], SendHost: *host, TLSVerify: *verify, SNIFromHost: *sni}
		if err := c.do("POST", "/v1/routes", req, &rep); err != nil {
			return err
		}
		printRoutes(os.Stdout, &rep)
		return nil
	case args[0] == "rm" && len(args) == 2:
		return c.do("DELETE", "/v1/routes/"+url.PathEscape(args[1]), nil, nil)
	}
	return fmt.Errorf("usage: tempeh ctl routes [add <host> <upstream> [-host upstream|<name>] [-tls-verify full|ignore_expiry|off] [-sni-from-host] | rm <host>]\n%s", routingUsage)
}

func (c *ctl) share(args []string) error {
	usage := fmt.Errorf("usage: tempeh ctl share <request-id> | -ip IP|CIDR|-asn N|-country CC|-host H|-path P|-rule ID|-q text|-mcp CALL|-bot NAME|-api NAME [-op OP]|-backend NAME [-action block] [-verified no] [-category C] [-status 4xx] [-limit 10000] [-ttl 24h] [-views 1] [-detail summary|technical] [-note text]")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("share", flag.ExitOnError)
	ttl := fs.String("ttl", "24h", "how long the link works, at most share.max_ttl")
	views := fs.Int("views", 1, "how often it can be opened; 0: any number until it expires")
	detail := fs.String("detail", "summary", "summary, or technical for someone debugging their client")
	note := fs.String("note", "", "shown at the top of the report")
	filter := map[string]*string{}
	for _, k := range []string{"ip", "asn", "country", "host", "path", "rule", "q", "mcp", "bot", "api", "op", "backend", "action", "verified", "category", "status"} {
		filter[k] = fs.String(k, "", "the decisions to share, as tempeh ctl events picks them")
	}
	limit := fs.Int("limit", 10000, "the newest this many, at most 10000; the same requests share a line")
	id := ""
	if !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	fs.Parse(args)
	opts := api.ShareRequest{TTL: *ttl, Views: views, Detail: *detail, Note: *note}
	var link api.ShareLink
	if id != "" {
		if err := c.do("POST", "/v1/events/"+url.PathEscape(id)+"/share", opts, &link); err != nil {
			return err
		}
	} else {
		req := api.ShareManyRequest{ShareRequest: opts, Filter: map[string]string{}, Limit: *limit}
		for k, v := range filter {
			if *v != "" {
				req.Filter[k] = *v
			}
		}
		if len(req.Filter) == 0 {
			return usage
		}
		if err := c.do("POST", "/v1/shares", req, &link); err != nil {
			return err
		}
	}
	if !c.json {
		printShareLink(os.Stdout, &link)
	}
	return nil
}

func printShareLink(w io.Writer, l *api.ShareLink) {
	fmt.Fprintln(w, clean(l.URL))
	what := ""
	if l.Count > 0 {
		what = fmt.Sprintf("%s (%s), ", decisions(l.Count), clean(l.Scope))
	}
	fmt.Fprintf(w, "%s%s detail, %s, until %s (id %s)\n", what, l.Detail, views(l.Views), l.Expires.Local().Format(time.DateTime), l.ID)
	fmt.Fprintln(w, "The link is shown only now: tempeh keeps no more than its hash.")
}

func decisions(n int) string {
	if n == 1 {
		return "1 decision"
	}
	return fmt.Sprintf("%d decisions", n)
}

func views(n int) string {
	switch n {
	case 0:
		return "any number of views"
	case 1:
		return "one view"
	}
	return fmt.Sprintf("%d views", n)
}

func (c *ctl) shares(args []string) error {
	switch {
	case len(args) == 0:
		var list []state.ShareInfo
		return c.get("/v1/shares", &list, func() { printShares(os.Stdout, list) })
	case args[0] == "rm" && len(args) == 2:
		return c.do("DELETE", "/v1/shares/"+url.PathEscape(args[1]), nil, nil)
	}
	return fmt.Errorf("usage: tempeh ctl shares [rm <id>]")
}

func printShares(w io.Writer, list []state.ShareInfo) {
	if len(list) == 0 {
		fmt.Fprintln(w, "no shared links")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tREQUEST\tHOST\tDETAIL\tVIEWED\tUNTIL\tBY")
	for _, s := range list {
		seen := fmt.Sprintf("%d of %d", s.Viewed, s.Views)
		if s.Views == 0 {
			seen = fmt.Sprintf("%d", s.Viewed)
		}
		req := clean(s.Event)
		if req == "" {
			req = decisions(s.Count)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, req, clean(s.Host), s.Detail, seen,
			s.Expires.Local().Format(time.DateTime), clean(s.By))
	}
	tw.Flush()
}

func (c *ctl) bots(args []string) error {
	var rep api.BotsReport
	switch {
	case len(args) == 0:
		return c.get("/v1/bots", &rep, func() { printBots(os.Stdout, &rep) })
	case len(args) == 1 && args[0] == "known":
		return c.get("/v1/bots", &rep, func() { printKnownBots(os.Stdout, &rep) })
	case len(args) == 2 && args[1] == "rules":
		if err := c.do("DELETE", "/v1/bots/"+url.PathEscape(args[0]), nil, &rep); err != nil {
			return err
		}
		printBots(os.Stdout, &rep)
		return nil
	case len(args) == 2:
		if err := c.do("PUT", "/v1/bots/"+url.PathEscape(args[0]), api.BotRuleRequest{Action: args[1]}, &rep); err != nil {
			return err
		}
		printBots(os.Stdout, &rep)
		return nil
	}
	return fmt.Errorf("usage: tempeh ctl bots [<category> allow|verified|challenge|block|rules | known]")
}

// botActionText says what a bot rule does.
var botActionText = map[string]string{
	state.BotAllow:     "verified bots allowed, the rules judge the others",
	state.BotVerified:  "verified bots allowed, the others blocked",
	state.BotChallenge: "all challenged",
	state.BotBlock:     "all blocked",
}

// printBots lists every category and what happens to its bots.
func printBots(w io.Writer, rep *api.BotsReport) {
	rules := map[string]state.BotRule{}
	for _, r := range rep.Rules {
		rules[r.Category] = r
	}
	for _, cat := range rep.Categories {
		r, ok := rules[cat]
		if !ok {
			fmt.Fprintf(w, "%s\trules decide\n", cat)
			continue
		}
		by := clean(r.By)
		if !r.Added.IsZero() { // set in tempeh.yaml: no time
			by += ", " + r.Added.Local().Format(time.DateTime)
		}
		fmt.Fprintf(w, "%s\t%s\tset by %s\n", cat, botActionText[r.Action], by)
	}
}

// printKnownBots lists the bots tempeh recognizes.
func printKnownBots(w io.Writer, rep *api.BotsReport) {
	for _, b := range rep.Catalog {
		fmt.Fprintf(w, "%s\t%s\t%s\n", b.Name, b.Category, cmp.Or(b.Operator, "-"))
	}
}

// printRoutes lists the routes, and where everything else goes.
func printRoutes(w io.Writer, rep *api.RoutesReport) {
	for _, r := range rep.Config {
		host, to := r.Host, r.Upstream
		var picks []string
		if r.Path != "" {
			picks = append(picks, "path "+r.Path)
			if r.Strip {
				picks[len(picks)-1] += ", stripped"
			}
		}
		if len(r.Methods) > 0 {
			picks = append(picks, strings.Join(r.Methods, ","))
		}
		if r.When != "" {
			picks = append(picks, "when "+r.When)
		}
		if r.Timeouts != "" {
			picks = append(picks, "timeouts: "+r.Timeouts)
		}
		if r.Balance != "" {
			picks = append(picks, r.Balance)
		}
		if len(picks) > 0 || r.Order > 1 || r.Name != "" {
			host += fmt.Sprintf(" #%d", r.Order)
			if r.Name != "" {
				host += " " + r.Name
			}
			if len(picks) > 0 {
				host += " (" + strings.Join(picks, "; ") + ")"
			}
		}
		if r.Backend != "" {
			to = "backend " + r.Backend + ": " + to
		}
		fmt.Fprintf(w, "%s\t%s\ttempeh.yaml\n", clean(host), clean(to))
	}
	for _, e := range rep.Added {
		fmt.Fprintf(w, "%s\t%s\tadded by %s, %s\n", clean(e.Host), clean(e.Upstream), clean(e.By), e.Added.Local().Format(time.DateTime))
	}
	fmt.Fprintf(w, "everything else\t%s\n", clean(rep.Main))
}

// printHosts lists the names served, and where each comes from.
func printHosts(w io.Writer, rep *api.HostsReport) {
	if rep.Any {
		fmt.Fprintln(w, "any name is served: hosts is empty")
		return
	}
	for _, n := range rep.Config {
		fmt.Fprintf(w, "%s\ttempeh.yaml\n", clean(n))
	}
	for _, e := range rep.Added {
		fmt.Fprintf(w, "%s\tadded by %s, %s\n", clean(e.Name), clean(e.By), e.Added.Local().Format(time.DateTime))
	}
}

func (c *ctl) openapi(args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return c.apiEndpoints(args[0], args[1:])
	}
	var apis []openapi.Status
	return c.get("/v1/openapi", &apis, func() {
		if len(apis) == 0 {
			fmt.Println("no APIs in openapi.apis")
			return
		}
		w := table()
		fmt.Fprintln(w, "API\tCHECKS\tDOCUMENT\tOPERATIONS\tLOADED\tLEARNED\tNOT IN IT")
		for _, a := range apis {
			checks := a.Host + a.Path
			if a.Path == "" {
				checks = a.Host + a.Base + "/"
			}
			doc, ops, at, missing := "not loaded yet (asked for with the first request)", "-", "-", fmt.Sprint(a.Undocumented)
			switch {
			case a.Source == "none":
				doc, missing = "none: endpoints only learned", "-"
			case a.Loaded:
				doc = a.From + " (" + a.Title + " " + a.Version + ", OpenAPI " + a.OpenAPI + ")"
				ops, at = fmt.Sprint(a.Operations), a.LoadedAt.Local().Format(time.DateTime)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", clean(a.Name), clean(checks), clean(doc), ops, at, a.Learned, missing)
			if a.Error != "" {
				fmt.Fprintf(w, "\t\tfailed: %s\t\t\t\t\n", clean(a.Error))
			}
		}
		w.Flush()
		fmt.Println("\ntempeh ctl openapi <api> lists the endpoints learned; -draft prints them as an OpenAPI document.")
	})
}

// apiEndpoints lists what tempeh learned of an API's endpoints, or prints
// it as an OpenAPI document.
func (c *ctl) apiEndpoints(name string, args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ExitOnError)
	draft := fs.Bool("draft", false, "print what was learned as an OpenAPI 3.1 document")
	fs.Parse(args)
	q := "?api=" + url.QueryEscape(name)
	if *draft {
		var doc json.RawMessage
		if err := c.do("GET", "/v1/openapi/draft"+q, nil, &doc); err != nil || c.json {
			return err
		}
		os.Stdout.Write(doc)
		fmt.Println()
		return nil
	}
	var eps []openapi.Endpoint
	return c.get("/v1/openapi/endpoints"+q, &eps, func() {
		if len(eps) == 0 {
			fmt.Println("nothing learned yet: only requests the upstream answered with 2xx or 3xx count")
			return
		}
		w := table()
		fmt.Fprintln(w, "ENDPOINT\tDOCUMENT\tCALLS\tANSWERS\tSENDS\tLAST")
		for _, e := range eps {
			in := "in it"
			if !e.InDocument {
				in = "NOT IN IT"
			}
			var answers []string
			for _, k := range []string{"1xx", "2xx", "3xx"} {
				if n := e.Statuses[k]; n > 0 {
					answers = append(answers, fmt.Sprintf("%s %d", k, n))
				}
			}
			var sends []string
			if len(e.Query) > 0 {
				sends = append(sends, "?"+strings.Join(e.Query, ","))
			}
			if len(e.Fields) > 0 {
				sends = append(sends, "{"+strings.Join(e.Fields, ",")+"}")
			} else if len(e.Types) > 0 {
				sends = append(sends, strings.Join(e.Types, ","))
			}
			fmt.Fprintf(w, "%s %s\t%s\t%d\t%s\t%s\t%s\n", e.Method, clean(e.Path), in, e.Calls, strings.Join(answers, ", "),
				short(clean(strings.Join(sends, " ")), 80), e.Last.Local().Format(time.DateTime))
		}
		w.Flush()
	})
}

func (c *ctl) swarms(args []string) error {
	fs := flag.NewFlagSet("swarms", flag.ExitOnError)
	host := fs.String("host", "", "only this host")
	top := fs.Int("top", 20, "rows")
	all := fs.Bool("all", false, "include swarms of a single client")
	fs.Parse(args)
	q := url.Values{"top": {fmt.Sprint(*top)}}
	if *host != "" {
		q.Set("host", *host)
	}
	var rep api.Swarms
	return c.get("/v1/swarms?"+q.Encode(), &rep, func() {
		node := "this worker"
		if rep.Node != "" {
			node = "worker " + clean(rep.Node)
		}
		fmt.Printf("last minute on %s, %d tracked\n", node, rep.Tracked)
		pct := func(x float64) string { return fmt.Sprintf("%.0f%%", x*100) }
		w := table()
		fmt.Fprintln(w, "SWARM\tHOST\tCLIENTS\tREQ/MIN\tPER CLIENT\tSPREAD\tNO COOKIE\tRETURNING\tNO REFERER\tCLEARED\tREFUSED\tPENALTY\tCOST\tBAN\tFAMILY")
		for _, s := range rep.Swarms {
			if s.IPs1m < 2 && !*all {
				continue
			}
			ban := "-"
			if s.Ban != "" {
				ban = s.Ban
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%.1f\t%s\t%s\t%s\t%s\t%s\t%s\t%.0f\t%d\t%s\t%s\n", s.ID, clean(s.Host), s.IPs1m, s.Rate1m, s.PerIP,
				pct(s.Spread), pct(s.Cookieless), pct(s.Returning), pct(s.Refererless), pct(s.Cleared), pct(s.Blocked), s.Penalty,
				s.Cost1m, ban, clean(s.Family))
		}
		w.Flush()
		fmt.Println("\ntempeh ctl ban <swarm>@<host> -ttl 1h bans one on its host; without @<host>, on every host.")
	})
}

func (c *ctl) attacks(args []string) error {
	fs := flag.NewFlagSet("attacks", flag.ExitOnError)
	host := fs.String("host", "", "only this host")
	kind := fs.String("kind", "", "only this kind: exploit, credentials, recon, relay, scraping, flood, automation")
	all := fs.Bool("all", false, "include those too small to show")
	fs.Parse(args)
	if id := fs.Arg(0); id != "" {
		var d api.AttackDetail
		return c.get("/v1/attacks/"+url.PathEscape(id), &d, func() { printAttack(&d) })
	}
	q := url.Values{}
	if *host != "" {
		q.Set("host", *host)
	}
	if *kind != "" {
		q.Set("kind", *kind)
	}
	if *all {
		q.Set("all", "1")
	}
	var l campaign.List
	return c.get("/v1/attacks?"+q.Encode(), &l, func() {
		for _, part := range []struct {
			title string
			views []campaign.View
		}{{"UNDER WAY", l.Open}, {"ENDED THIS WEEK", l.Ended}} {
			fmt.Println(part.title)
			if len(part.views) == 0 {
				fmt.Println("  none")
			}
			w := table()
			for _, v := range part.views {
				mark := "-"
				if v.GotThrough > 0 {
					mark = "GOT PAST"
				} else if len(v.Novel) > 0 {
					mark = "new"
				}
				fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\n", v.ID, v.Start.Local().Format("Jan 2 15:04"), v.Kind, mark, clean(v.Summary))
			}
			w.Flush()
		}
		fmt.Println("\ntempeh ctl attacks <id> shows one at length.")
	})
}

// printAttack prints one attack at length.
func printAttack(d *api.AttackDetail) {
	fmt.Println(clean(d.Summary))
	end := "under way"
	if !d.End.IsZero() {
		end = "ended " + d.End.Local().Format("Jan 2 15:04")
	}
	fmt.Printf("%s on %s since %s, %s\n", d.Kind, clean(d.Host), d.Start.Local().Format("Jan 2 15:04"), end)
	fmt.Printf("actor: %s %s\n", d.Actor.Kind, clean(d.Actor.Value))
	for k, n := range d.Through {
		fmt.Printf("got past (%s): %d\n", k, n)
	}
	for _, n := range d.Novel {
		fmt.Printf("new %s: %s\n", n.Kind, clean(n.Value))
	}
	list := func(title string, kvs []campaign.KV) {
		if len(kvs) == 0 {
			return
		}
		fmt.Println(title)
		w := table()
		for _, kv := range kvs {
			fmt.Fprintf(w, "  %s\t%d\n", clean(kv.Key), kv.Count)
		}
		w.Flush()
	}
	list("PATHS", d.Paths)
	list("RULES", d.Rules)
	list("CLIENTS", d.ClientIPs)
	list("NETWORKS", d.Networks)
	list("COUNTRIES", d.Countries)
	list("TLS FINGERPRINTS", d.JA4s)
	for _, r := range d.Related {
		fmt.Printf("same actor: %s %s at %s\n", r.ID, r.Kind, r.Start.Local().Format("Jan 2 15:04"))
	}
	for _, s := range d.Suggestions {
		fmt.Printf("\nsuggested rule (%d requests, none of %d good):\n%s\n", s.Hits, s.GoodOf, s.YAML)
	}
}

func (c *ctl) events(args []string) error {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	n := fs.Int("n", 20, "number of events")
	action := fs.String("action", "", "allow, challenge, tarpit, block or shadow (shadow differs from enforced)")
	ip := fs.String("ip", "", "client address, or a network: 203.0.113.0/24, 2001:db8:1::/64")
	rule := fs.String("rule", "", "rule id")
	search := fs.String("q", "", "a query in Lucene's syntax: sqlmap, action:block AND NOT country:AT, status:[400 TO 499]")
	category := fs.String("category", "", "client category: browser, tool, ai_crawler, ... (unknown for none)")
	status := fs.String("status", "", "response status: 404, or a class: 4xx")
	mcp := fs.String("mcp", "", "MCP endpoint, or a call as the MCP calls list names it (\"docs: tools/list\")")
	bot := fs.String("bot", "", "the bot a client claims to be: ClaudeBot, GPTBot, ...")
	verified := fs.String("verified", "", "with -bot: yes, no (not verified) or unverifiable")
	apiName := fs.String("api", "", "an API, as openapi.apis names it")
	op := fs.String("op", "", "with -api: one of its operations (\"GET /items/{id}\"), or unknown for what its document lacks")
	backend := fs.String("backend", "", "the route that took the requests (req.backend); - for the main upstream")
	older := fs.Bool("older", false, "older than the decisions in memory, from events.history (Graylog, Loki, OpenSearch, Elasticsearch)")
	cursor := fs.String("cursor", "", "with -older: go on where the last page said")
	fs.Parse(args)
	q := url.Values{"limit": {fmt.Sprint(*n)}, "action": {*action}, "ip": {*ip}, "rule": {*rule}, "q": {*search}}
	for k, v := range map[string]string{"category": *category, "status": *status, "mcp": *mcp, "bot": *bot, "verified": *verified, "api": *apiName, "op": *op, "backend": *backend, "cursor": *cursor} {
		if v != "" {
			q.Set(k, v)
		}
	}
	var evs []events.Event
	if *older {
		var page api.HistoryPage
		return c.get("/v1/events/history?"+q.Encode(), &page, func() {
			evs = page.Events
			printEvents(evs)
			if page.Cursor != "" {
				fmt.Printf("\nolder: tempeh ctl events -older -cursor %s (with the same filters)\n", page.Cursor)
			}
		})
	}
	return c.get("/v1/events?"+q.Encode(), &evs, func() { printEvents(evs) })
}

// printEvents prints decisions as a table, newest first; older ones (read
// back from events.history) with their date.
func printEvents(evs []events.Event) {
	w := table()
	fmt.Fprintln(w, "TIME\tID\tACTION\tSCORE\tSTATUS\tCLIENT\tCATEGORY\tREQUEST\tREASON")
	for _, e := range evs {
		r := e.Request
		act := string(e.Decision.Action)
		if e.Decision.ShadowAction != e.Decision.Action {
			act += " (shadow: " + string(e.Decision.ShadowAction) + ")"
		}
		at := r.Time.Local().Format("15:04:05")
		if e.History != "" {
			at = r.Time.Local().Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s %s\t%s\n", at, clean(r.ID), act,
			e.Decision.Score, r.Status, clean(r.ClientIP), clean(r.Client.Category), short(r.Method, 16), short(r.URI(), 50), short(e.Decision.Reason, 40))
	}
	w.Flush()
}

func (c *ctl) why(id string) error {
	var e events.Event
	return c.get("/v1/events/"+url.PathEscape(id), &e, func() { explain.Write(os.Stdout, &e) })
}

// clean makes a value from an event safe to print on a terminal: control
// characters (escape sequences, line breaks, tabs that would shift table
// columns) are shown as \xNN instead of being interpreted. Events contain
// what clients sent (host, path, SNI, ...), so everything printed from
// them goes through here or through short.
func clean(s string) string { return explain.Clean(s) }

// short shortens s to n runes for table cells, after cleaning it.
func short(s string, n int) string { return explain.Short(s, n) }

func (c *ctl) tokens(args []string) error {
	switch {
	case len(args) == 0:
		var list []api.TokenView
		return c.get("/v1/tokens", &list, func() { printTokens(os.Stdout, list) })
	case args[0] == "add" && len(args) >= 2:
		fs := flag.NewFlagSet("tokens add", flag.ExitOnError)
		role := fs.String("role", "", "viewer, operator or admin")
		ttl := fs.String("ttl", "", "how long it works (90d, 720h); default: until taken back")
		fs.Parse(args[2:])
		var made api.TokenCreated
		if err := c.do("POST", "/v1/tokens", map[string]string{"name": args[1], "role": *role, "ttl": *ttl}, &made); err != nil {
			return err
		}
		fmt.Printf("%s\n\ntoken %s (%s), %s: keep it now, it is not shown again\n", made.Token, made.ID, clean(made.Name), made.Role)
		return nil
	case args[0] == "rm" && len(args) == 2:
		return c.do("DELETE", "/v1/tokens/"+url.PathEscape(args[1]), nil, nil)
	}
	return fmt.Errorf("usage: tempeh ctl tokens [add <name> -role viewer|operator|admin [-ttl 90d] | rm <id>]")
}

func printTokens(w io.Writer, list []api.TokenView) {
	if len(list) == 0 {
		fmt.Fprintln(w, "no tokens made with a role")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tROLE\tUNTIL\tBY")
	for _, t := range list {
		until := "taken back"
		if !t.Expires.IsZero() {
			until = t.Expires.Local().Format(time.DateTime)
			if t.Expired {
				until += " (expired)"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", t.ID, clean(t.Name), t.Role, until, clean(t.By))
	}
	tw.Flush()
}

// servers lists the upstream addresses drained or in maintenance, or
// changes one.
func (c *ctl) servers(args []string) error {
	usage := fmt.Errorf("usage: tempeh ctl servers [drain|maintenance <address> [-reason text] [-for 2h] [-force] | ready <address>]")
	if len(args) == 0 {
		var list []state.ServerState
		if err := c.do("GET", "/v1/servers", nil, &list); err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("every upstream address takes requests")
			return nil
		}
		w := table()
		fmt.Fprintln(w, "ADDRESS\tSTATE\tSINCE\tUNTIL\tBY\tREASON")
		for _, e := range list {
			until := "set ready"
			if !e.Until.IsZero() {
				until = e.Until.Local().Format(time.DateTime)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(e.Address), e.State, e.Since.Local().Format(time.DateTime), until, clean(e.By), clean(e.Reason))
		}
		return w.Flush()
	}
	if len(args) < 2 {
		return usage
	}
	what, addr := args[0], args[1]
	fs := flag.NewFlagSet("servers", flag.ExitOnError)
	reason := fs.String("reason", "", "free text, kept with the state")
	ttl := fs.String("for", "", "take requests again by itself after this, e.g. 2h; at most 7 days")
	force := fs.Bool("force", false, "even the last address of an upstream that takes new requests")
	fs.Parse(args[2:])
	switch what {
	case "ready":
		if err := c.do("POST", "/v1/servers", api.ServerRequest{Address: addr, State: "ready"}, nil); err != nil {
			return err
		}
		fmt.Println(addr + " takes requests again")
		return nil
	case state.ServerDrain, state.ServerMaintenance:
		var e state.ServerState
		if err := c.do("POST", "/v1/servers", api.ServerRequest{Address: addr, State: what, Reason: *reason, TTL: *ttl, Force: *force}, &e); err != nil {
			return err
		}
		fmt.Printf("%s: %s", e.Address, e.State)
		if !e.Until.IsZero() {
			fmt.Printf(" until %s", e.Until.Local().Format(time.DateTime))
		}
		fmt.Println()
		return nil
	}
	return usage
}

func (c *ctl) audit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	since := fs.String("since", "24h", "how far back (1h, 24h, 7d) or a time (2026-11-16T12:00:00Z); \"\" for all")
	kind := fs.String("kind", "", "change, sign-in, refused, automatic or view")
	actor := fs.String("actor", "", "who acted, as the list names them: a user, a token, tempeh, anonymous")
	action := fs.String("action", "", "the route, as the list names it: \"POST /v1/bans\"")
	search := fs.String("q", "", "a part of the record")
	n := fs.Int("n", 50, "number of records")
	offset := fs.Int("offset", 0, "skip this many, for the next page")
	fs.Parse(args)
	q := url.Values{"limit": {fmt.Sprint(*n)}}
	for k, v := range map[string]string{"since": *since, "kind": *kind, "actor": *actor, "action": *action, "q": *search} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if *offset > 0 {
		q.Set("offset", fmt.Sprint(*offset))
	}
	var p audit.Page
	return c.get("/v1/audit?"+q.Encode(), &p, func() {
		w := table()
		fmt.Fprintln(w, "TIME\tWORKER\tKIND\tACTOR\tWHAT\tSTATUS\tOUTCOME")
		for _, e := range p.Entries {
			what := e.Action
			if what == "" {
				what = e.Message
			}
			status := ""
			if e.Status != 0 {
				status = fmt.Sprint(e.Status)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s (%s)\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), clean(e.Node), e.Kind,
				short(e.Actor, 40), e.ActorType, short(what, 60), status, e.Outcome)
		}
		w.Flush()
		if shown := *offset + len(p.Entries); shown < p.Total {
			fmt.Printf("\n%d to %d of %d; more: tempeh ctl audit -offset %d (with the same filters)\n", *offset+1, shown, p.Total, shown)
		}
		if p.Error != "" {
			fmt.Printf("\nthe shared stream could not be read (%s): this host's files only\n", clean(p.Error))
		}
	})
}

// bypassWhat says what a bypass of mode does, for ctl's lines.
func bypassWhat(mode string) string {
	switch mode {
	case state.ModeAttack:
		return "challenging everyone on"
	case state.ModeWait:
		return "waiting room open on"
	}
	return "not enforcing on"
}

// cache shows what the cache keeps on this worker, or purges a host's
// answers on every worker.
func (c *ctl) cache(args []string) error {
	usage := fmt.Errorf("usage: tempeh ctl cache [purge <host>|all [<path prefix>]]")
	if len(args) == 0 {
		var v api.CacheView
		if err := c.do("GET", "/v1/cache", nil, &v); err != nil {
			return err
		}
		if len(v.Hosts) == 0 {
			fmt.Println("the cache is off: cache.hosts names the hosts it keeps")
			return nil
		}
		fmt.Printf("hosts: %s (%d rules)\n", clean(strings.Join(v.Hosts, ", ")), v.Rules)
		worker := ""
		if v.Node != "" {
			worker = " on " + clean(v.Node)
		}
		fmt.Printf("kept%s: %d answers, %.1f of %d MiB\n", worker, v.Store.Entries, float64(v.Store.Bytes)/(1<<20), v.Store.Max>>20)
		if len(v.Purges) > 0 {
			w := table()
			fmt.Fprintln(w, "PURGED\tHOST\tPATH\tBY")
			for _, p := range v.Purges {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.At.Local().Format(time.DateTime), clean(p.Host), clean(cmp.Or(p.Path, "/")), clean(p.By))
			}
			return w.Flush()
		}
		return nil
	}
	if args[0] != "purge" || len(args) < 2 || len(args) > 3 {
		return usage
	}
	req := api.PurgeRequest{Host: args[1]}
	if req.Host == "all" {
		req.Host = "*"
	}
	if len(args) == 3 {
		req.Path = args[2]
	}
	var out struct {
		Here int `json:"here"`
	}
	if err := c.do("POST", "/v1/cache/purge", req, &out); err != nil {
		return err
	}
	fmt.Printf("purged: %d addresses on this worker, the others on their next sync\n", out.Here)
	return nil
}
