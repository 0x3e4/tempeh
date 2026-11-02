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
	"strings"
	"text/tabwriter"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

const ctlUsage = `Usage: tempeh ctl [-url URL] [-token T] [-json] <command> [args]

Commands:
  status                          counters and loaded rules
  rules [-source policy|sigma] [-hits]
                                  rules with hit counters
  rule <id> -mode enforce|shadow|off|default
                                  change a rule's mode at runtime (persisted)
  reload                          reload policies and Sigma rules from disk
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
  bypass all|<host> -for 1h [-reason text]
                                  stop enforcing for a while, at most 24h
  bypass off all|<host>           enforce again
  attack all|<host> -for 1h [-reason text]
                                  challenge everyone for a while, at most 24h
  attack off all|<host>           stop that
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
  bots                            what happens to the bots of each category
  bots <category> allow|verified|challenge|block|rules
                                  allow verified bots, allow only verified
                                  ones, challenge or block them all, or leave
                                  the category to the rules again
  bots known                      the bots tempeh recognizes by name
  blocklist                       what "tempeh enforce" drops in the kernel
  unblock <prefix>                remove an escalated client from the kernel blocklist
  bans                            list active bans
  swarms [-host h] [-top 20] [-all]
                                  the swarms of the last minute with the most
                                  clients, as the worker answering counts them
  ban <ip|cidr|ja4|swarm[@host]> [-ttl 1h] [-reason text]
                                  ban a client identity, or a swarm on one
                                  host or on all of them
  unban <ban-id>                  remove a ban
  forgive <ip>                    clear a client's reputation and kernel block
  allow <ip>                      let an address past every rule, for good
  events [-n 20] [-action allow|challenge|tarpit|block|shadow] [-ip IP] [-rule ID] [-q text]
                                  recent decisions, newest first
  why <request-id>                explain one decision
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
	case "bans":
		return c.bans()
	case "ban":
		return c.ban(rest)
	case "bypass":
		return c.bypass(rest, "")
	case "attack":
		return c.bypass(rest, state.ModeAttack)
	case "hosts":
		return c.hosts(rest)
	case "routes":
		return c.routes(rest)
	case "bots":
		return c.bots(rest)
	case "swarms":
		return c.swarms(rest)
	case "forgive", "allow":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl %s <ip>", cmd)
		}
		return c.do("POST", "/v1/clients/"+url.PathEscape(rest[0])+"/"+cmd, nil, nil)
	case "unban":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl unban <ban-id>")
		}
		return c.do("DELETE", "/v1/bans/"+url.PathEscape(rest[0]), nil, nil)
	case "events":
		return c.events(rest)
	case "why":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl why <request-id>")
		}
		return c.why(rest[0])
	case "rule":
		return c.ruleMode(rest)
	case "sigma":
		return c.sigma(rest)
	case "stats":
		return c.stats(rest)
	case "blocklist":
		return c.blocklist()
	case "unblock":
		if len(rest) != 1 {
			return fmt.Errorf("usage: tempeh ctl unblock <prefix>")
		}
		p := rest[0]
		if !strings.Contains(p, "/") { // a bare address: its kernel prefix
			if a, err := netip.ParseAddr(p); err == nil {
				p = state.KernelPrefix(a).String()
			}
		}
		if err := c.do("DELETE", "/v1/blocklist?prefix="+url.QueryEscape(p), nil, nil); err != nil {
			return err
		}
		fmt.Println("unblocked", p, "and reset its reputation")
		return nil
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
	})
}

func (c *ctl) rules(args []string) error {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	source := fs.String("source", "", "policy or sigma")
	hitsOnly := fs.Bool("hits", false, "only rules that matched at least once")
	fs.Parse(args)
	var rules []engine.RuleStat
	return c.get("/v1/rules?source="+url.QueryEscape(*source), &rules, func() {
		sort.SliceStable(rules, func(i, j int) bool { return rules[i].Hits > rules[j].Hits })
		w := table()
		fmt.Fprintln(w, "HITS\tSOURCE\tMODE\tACTION\tSCORE\tID\tTITLE")
		for _, r := range rules {
			if *hitsOnly && r.Hits == 0 {
				continue
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\t%s\n", r.Hits, r.Source, r.Mode, r.Action, r.Score, short(r.ID, 36), short(r.Title, 60))
		}
		w.Flush()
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
	return nil
}

func (c *ctl) bans() error {
	var bans []state.Ban
	return c.get("/v1/bans", &bans, func() {
		w := table()
		fmt.Fprintln(w, "ID\tKIND\tVALUE\tEXPIRES\tHITS\tREASON")
		for _, b := range bans {
			exp := "never"
			if !b.Expires.IsZero() {
				exp = time.Until(b.Expires).Round(time.Second).String()
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", b.ID, b.Kind, clean(b.Value), exp, b.Hits, clean(b.Reason))
		}
		w.Flush()
	})
}

// swarmBan is a swarm id, optionally with @host. JA4 fingerprints have
// underscores, so they never look like one.
var swarmBan = regexp.MustCompile(`^[0-9a-fA-F]{12}(@|$)`)

func (c *ctl) ban(args []string) error {
	// Allow flags before or after the value: "ban 1.2.3.4 -ttl 1h".
	var value string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		value, args = args[0], args[1:]
	}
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
	kind := "ja4"
	if _, err := netip.ParseAddr(value); err == nil {
		kind = "ip"
	} else if _, err := netip.ParsePrefix(value); err == nil {
		kind = "cidr"
	} else if swarmBan.MatchString(value) {
		kind = "swarm"
	}
	var ban state.Ban
	if err := c.do("POST", "/v1/bans", api.BanRequest{Kind: kind, Value: value, Reason: *reason, TTL: *ttl}, &ban); err != nil || c.json {
		return err
	}
	fmt.Printf("banned %s %s (id %s)\n", ban.Kind, ban.Value, ban.ID)
	return nil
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
			what := "not enforcing on"
			if b.Mode == state.ModeAttack {
				what = "challenging everyone on"
			}
			fmt.Printf("%s %s until %s, by %s, %s\n", what, clean(b.Host), b.Until.Local().Format(time.DateTime), clean(b.By), clean(b.Reason))
		}
		return nil
	}
	if args[0] == "off" {
		if len(args) != 2 {
			return fmt.Errorf("usage: tempeh ctl bypass|attack off all|<host>")
		}
		return c.do("DELETE", "/v1/bypass/"+url.PathEscape(args[1]), nil, nil)
	}
	host, args := args[0], args[1:]
	fs := flag.NewFlagSet("bypass", flag.ExitOnError)
	ttl := fs.String("for", "", "duration, e.g. 30m, at most 24h")
	reason := fs.String("reason", "", "free text")
	fs.Parse(args)
	if *ttl == "" {
		return fmt.Errorf("usage: tempeh ctl bypass|attack all|<host> -for 1h [-reason text]")
	}
	var b state.Bypass
	if err := c.do("POST", "/v1/bypass", api.BypassRequest{Host: host, Mode: mode, TTL: *ttl, Reason: *reason}, &b); err != nil {
		return err
	}
	what := "not enforcing on"
	if mode == state.ModeAttack {
		what = "challenging everyone on"
	}
	fmt.Printf("%s %s until %s\n", what, b.Host, b.Until.Local().Format(time.DateTime))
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
	return fmt.Errorf("usage: tempeh ctl routes [add <host> <upstream> [-host upstream|<name>] [-tls-verify full|ignore_expiry|off] [-sni-from-host] | rm <host>]")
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
		fmt.Fprintf(w, "%s\t%s\tset by %s, %s\n", cat, botActionText[r.Action], clean(r.By), r.Added.Local().Format(time.DateTime))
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
		fmt.Fprintf(w, "%s\t%s\ttempeh.yaml\n", clean(r.Host), clean(r.Upstream))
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

func (c *ctl) events(args []string) error {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	n := fs.Int("n", 20, "number of events")
	action := fs.String("action", "", "allow, challenge, tarpit, block or shadow (shadow differs from enforced)")
	ip := fs.String("ip", "", "client ip")
	rule := fs.String("rule", "", "rule id")
	search := fs.String("q", "", "text: a JA4, request id, path, user agent, rule, ...")
	fs.Parse(args)
	q := url.Values{"limit": {fmt.Sprint(*n)}, "action": {*action}, "ip": {*ip}, "rule": {*rule}, "q": {*search}}
	var evs []events.Event
	return c.get("/v1/events?"+q.Encode(), &evs, func() {
		w := table()
		fmt.Fprintln(w, "TIME\tID\tACTION\tSCORE\tSTATUS\tCLIENT\tCATEGORY\tREQUEST\tREASON")
		for _, e := range evs {
			r := e.Request
			act := string(e.Decision.Action)
			if e.Decision.ShadowAction != e.Decision.Action {
				act += " (shadow: " + string(e.Decision.ShadowAction) + ")"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s %s\t%s\n", r.Time.Local().Format("15:04:05"), r.ID, act,
				e.Decision.Score, r.Status, r.ClientIP, clean(r.Client.Category), short(r.Method, 16), short(r.URI(), 50), short(e.Decision.Reason, 40))
		}
		w.Flush()
	})
}

func (c *ctl) why(id string) error {
	var e events.Event
	return c.get("/v1/events/"+url.PathEscape(id), &e, func() { explain(os.Stdout, &e) })
}

// explain prints a human-readable decision trace.
func explain(w io.Writer, e *events.Event) {
	r, d := &e.Request, &e.Decision
	fmt.Fprintf(w, "Request %s at %s\n", r.ID, r.Time.Format(time.RFC3339))
	fmt.Fprintf(w, "  %s %s://%s%s  %s\n", clean(r.Method), clean(r.Scheme), clean(r.Host), clean(r.URI()), clean(r.Proto))
	fmt.Fprintf(w, "  client %s  category=%s family=%s bot_score=%d", r.ClientIP, clean(r.Client.Category), clean(r.Client.UAFamily), r.Client.BotScore)
	if r.Client.Bot != "" {
		fmt.Fprintf(w, " bot=%s", clean(r.Client.Bot))
	}
	fmt.Fprintf(w, "\n  user-agent: %q\n", r.Headers["user-agent"])
	if c := &r.Client; c.Operator != "" {
		fmt.Fprintf(w, "  operator: %s", clean(c.Operator))
		if c.AIPurpose != "" {
			fmt.Fprintf(w, " (%s)", clean(c.AIPurpose))
		}
		switch {
		case c.VerifiedBy != "":
			fmt.Fprintf(w, ", verified by %s", strings.ReplaceAll(c.VerifiedBy, "_", " "))
			if c.SignatureAgent != "" {
				fmt.Fprintf(w, " from %s", clean(c.SignatureAgent))
			}
		case c.Verifiable:
			fmt.Fprint(w, ", NOT verified although the operator documents how")
		default:
			fmt.Fprint(w, ", not verifiable")
		}
		fmt.Fprintln(w)
	}
	if r.TLS.Present {
		fmt.Fprintf(w, "  tls: ja4=%s alpn=%s grease=%v sni=%s", clean(r.TLS.JA4), clean(r.TLS.ALPN), r.TLS.GREASE, clean(r.TLS.SNI))
		if r.TLS.RTTms > 0 {
			fmt.Fprintf(w, " rtt=%.1fms", r.TLS.RTTms)
		}
		fmt.Fprintln(w)
	}
	if t := &r.TCP; t.Present {
		fmt.Fprintf(w, "  tcp: %s os=%s ttl=%d hops=%d rtt=%.1fms", clean(t.Fingerprint), cmp.Or(t.OS, "unknown"), t.TTL, t.Hops, t.RTTms)
		if c := &r.Client; c.RTTGapms > 0 {
			fmt.Fprintf(w, " gap=%.1fms", c.RTTGapms)
		}
		fmt.Fprintln(w)
	}
	if c := &r.Client; len(c.BrowserGaps) > 0 || c.UAOSMismatch || c.EarlyRetries1m > 0 || c.Returning {
		var notes []string
		if len(c.BrowserGaps) > 0 {
			notes = append(notes, "lacks what its browser sends: "+strings.Join(c.BrowserGaps, ", "))
		}
		if c.UAOSMismatch {
			notes = append(notes, "user-agent names another OS than its TCP stack")
		}
		if c.EarlyRetries1m > 0 {
			notes = append(notes, fmt.Sprintf("%d requests in the last minute before Retry-After had passed", c.EarlyRetries1m))
		}
		if c.Returning {
			notes = append(notes, "came back with its visitor cookie")
		}
		fmt.Fprintf(w, "  signals: %s\n", clean(strings.Join(notes, "; ")))
	}
	if b := r.Body.Summary(); b != "" {
		fmt.Fprintf(w, "  body: %s\n", clean(b))
	}
	if r.Robots != "" {
		fmt.Fprintf(w, "  robots.txt: %s for %s\n", r.Robots, clean(r.Client.Bot))
	}
	if m := &r.MCP; m.Endpoint != "" {
		fmt.Fprintf(w, "  mcp: %s, %s", clean(m.Endpoint), clean(m.Kind))
		if len(m.Methods) > 0 {
			fmt.Fprintf(w, ", methods %s", clean(strings.Join(m.Methods, " ")))
		}
		if len(m.Tools) > 0 {
			fmt.Fprintf(w, ", tools %s", clean(strings.Join(m.Tools, " ")))
		}
		if m.Kind == "message" && !m.Valid {
			fmt.Fprint(w, ", not JSON-RPC")
		}
		fmt.Fprintln(w)
	}
	if sw := &r.Swarm; sw.ID != "" {
		fmt.Fprintf(w, "  swarm %s: %d requests from %d clients in the last minute, spread %.2f, %.0f%% without cookie, %.0f%% returning, %.0f%% without referer, %.0f%% refused, penalty %.0f, cost %d\n",
			sw.ID, sw.Rate1m, sw.IPs1m, sw.Spread, sw.Cookieless*100, sw.Returning*100, sw.Refererless*100, sw.Blocked*100, sw.Penalty, sw.Cost1m)
	}
	if r.Cost > 0 {
		fmt.Fprintf(w, "  cost: %d expected", r.Cost)
		if r.CostSpent > 0 {
			fmt.Fprintf(w, ", %d spent", r.CostSpent)
		}
		fmt.Fprintf(w, " (route %s); client %d in the last minute\n", clean(r.Route), r.Client.Cost1m)
	}
	if r.Client.UATLSMismatch {
		fmt.Fprintln(w, "  ! user-agent claims a browser the TLS handshake does not match")
	}
	fmt.Fprintf(w, "  behaviour: rate_1m=%d not_found_1m=%d errors_1m=%d distinct_paths_1m=%d penalty=%.1f\n",
		r.Client.Rate1m, r.Client.NotFound1m, r.Client.Errors1m, r.Client.DistinctPaths1m, r.Client.Penalty)

	fmt.Fprintf(w, "\nDecision: %s  (score %d", strings.ToUpper(string(d.Action)), d.Score)
	if d.Reason != "" {
		fmt.Fprintf(w, ", reason: %s", clean(d.Reason))
	}
	fmt.Fprintln(w, ")")
	if d.ShadowAction != d.Action || d.ShadowScore != d.Score {
		fmt.Fprintf(w, "  with shadow rules enforced: %s (score %d)\n", d.ShadowAction, d.ShadowScore)
	}
	printMatches := func(title string, ms []engine.Match) {
		if len(ms) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s:\n", title)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, m := range ms {
			effect := string(m.Action)
			if m.Action == engine.ActionScore {
				effect = fmt.Sprintf("+%d", m.Score)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", effect, m.Mode, m.Source, short(m.Rule, 36), clean(m.Title))
		}
		tw.Flush()
	}
	printMatches("Matched rules", d.Matches)
	printMatches("Matched after the response (added to the client's reputation)", e.ResponseMatches)
	for _, err := range d.Errors {
		fmt.Fprintln(w, "  rule error:", clean(err))
	}
	fmt.Fprintf(w, "\nResponse status %d %s, handled in %.2f ms", r.Status, http.StatusText(r.Status), e.DurationMS)
	if e.Node != "" {
		fmt.Fprintf(w, " by worker %s", clean(e.Node))
	}
	fmt.Fprintln(w)
}

// clean makes a value from an event safe to print on a terminal: control
// characters (escape sequences, line breaks, tabs that would shift table
// columns) are shown as \xNN instead of being interpreted. Events contain
// what clients sent (host, path, SNI, ...), so everything printed from
// them goes through here or through short.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.IndexFunc(s, isCtl) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isCtl(r) {
			fmt.Fprintf(&b, "\\x%02x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isCtl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) }

// short shortens s to n runes for table cells, after cleaning it.
func short(s string, n int) string {
	s = clean(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
