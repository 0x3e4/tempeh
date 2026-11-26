package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/history"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/sigma"
	"github.com/0x3e4/tempeh/internal/state"
)

// loadModes reads the rule mode overrides set through the API, so offline
// commands see the same modes as the running instance.
func loadModes(cfg *config.Config) map[string]engine.Mode {
	m, err := state.NewRuleModes(cfg.State.RuleModesFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
		return nil
	}
	return m.All()
}

// loadExceptions reads the rule exceptions made on the dashboard, as
// loadModes does the modes.
func loadExceptions(cfg *config.Config) []state.RuleException {
	if cfg.State.BansFile == "" {
		return nil
	}
	x, err := state.NewExceptions(filepath.Join(filepath.Dir(cfg.State.BansFile), "rule_exceptions.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
		return nil
	}
	return x.List()
}

// pathList is a repeatable string flag.
type pathList []string

func (p *pathList) String() string     { return strings.Join(*p, ",") }
func (p *pathList) Set(v string) error { *p = append(*p, v); return nil }

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file")
	verbose := fs.Bool("v", false, "list skipped Sigma rules too")
	fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	_, d := cfg.BuildRules(loadModes(cfg), loadExceptions(cfg))
	fmt.Printf("config ok, upstream %s\n", cfg.Upstream)
	fmt.Printf("policies: %d rules loaded from %s\n", d.Policies, strings.Join(cfg.Policies, ", "))
	for _, e := range d.PolicyErrors {
		fmt.Println("  ERROR", e)
	}
	for _, w := range d.PolicyWarnings {
		fmt.Println("  WARNING", w)
	}
	printSigmaReport(d.Sigma, *verbose)
	// events.history's token and CA file, as the environment given to
	// check has them (docker run --env-file .env ... check): tempeh starts
	// without it otherwise. The log system itself is not asked.
	historyErr := error(nil)
	if h := cfg.Events.History; h.From != "" {
		if _, historyErr = history.New(h); historyErr != nil {
			fmt.Println("events.history: ERROR", historyErr)
		} else {
			fmt.Printf("events.history: reads older decisions back from %s at %s\n", h.From, h.URL)
		}
	}
	if !d.OK() {
		return errors.New("some rules failed to load")
	}
	if historyErr != nil {
		return errors.New("events.history would be off")
	}
	return nil
}

func printSigmaReport(rep *sigma.Report, verbose bool) {
	enforced := 0
	for _, r := range rep.Loaded {
		if r.Meta().Mode == engine.ModeEnforce {
			enforced++
		}
	}
	fmt.Printf("sigma: %d rules loaded (%d enforced, %d shadow), %d skipped, %d failed\n",
		len(rep.Loaded), enforced, len(rep.Loaded)-enforced, len(rep.Skipped), len(rep.Failed))
	for _, f := range rep.Failed {
		fmt.Printf("  FAILED %s: %s\n", f.File, f.Reason)
	}
	if verbose {
		for _, s := range rep.Skipped {
			fmt.Printf("  skipped %s: %s\n", s.File, s.Reason)
		}
	}
}

func cmdSigma(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tempeh sigma sync [-dest dir] | lint <paths...>")
	}
	switch args[0] {
	case "lint":
		fs := flag.NewFlagSet("sigma lint", flag.ExitOnError)
		cats := fs.String("categories", "webserver,proxy", "logsource categories to accept")
		verbose := fs.Bool("v", false, "list skipped rules too")
		fs.Parse(args[1:])
		if fs.NArg() == 0 {
			return errors.New("usage: tempeh sigma lint [-categories webserver,proxy] <paths...>")
		}
		files, errs := policy.Expand(fs.Args())
		for _, e := range errs {
			return e
		}
		opt := sigma.DefaultOptions()
		opt.Categories = strings.Split(*cats, ",")
		rep := sigma.Load(files, opt)
		if _, issues := sigma.Link(rep.Loaded); len(issues) > 0 { // correlations whose rules are not there
			rep.Failed = append(rep.Failed, issues...)
		}
		printSigmaReport(rep, *verbose)
		if len(rep.Failed) > 0 {
			return errors.New("some rules are not supported")
		}
		return nil
	case "sync":
		return sigmaSync(args[1:])
	}
	return fmt.Errorf("unknown sigma command %q", args[0])
}

// sigmaSync downloads the SigmaHQ repository archive and keeps the rules for
// the webserver and proxy logsources.
func sigmaSync(args []string) error {
	fs := flag.NewFlagSet("sigma sync", flag.ExitOnError)
	dest := fs.String("dest", "rules/sigma/sigmahq", "destination directory (replaced)")
	src := fs.String("url", sigma.DefaultArchive, "archive URL")
	fs.Parse(args)

	tmp := *dest + ".tmp"
	os.RemoveAll(tmp)
	f, err := sigma.Download(context.Background(), &http.Client{Timeout: 5 * time.Minute}, *src, "", tmp)
	if err != nil {
		os.RemoveAll(tmp)
		return err
	}
	os.RemoveAll(*dest)
	if err := os.Rename(tmp, *dest); err != nil {
		return err
	}
	fmt.Printf("synced %d Sigma rules into %s (licensed under the Detection Rule License, see %s/LICENSE)\n",
		f.Rules, *dest, *dest)
	fmt.Println("run `tempeh sigma lint` to check them, and `tempeh ctl reload` to activate")
	return nil
}

func cmdSimulate(args []string) error {
	fs := flag.NewFlagSet("simulate", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file")
	evPath := fs.String("events", "", "recorded events (JSONL); defaults to events.path from the config")
	var policies, sigmaPaths pathList
	fs.Var(&policies, "policies", "policy file or directory to use instead of the configured ones (repeatable)")
	fs.Var(&sigmaPaths, "sigma", "Sigma file or directory to use instead of the configured ones (repeatable)")
	examples := fs.Int("examples", 10, "changed decisions to show")
	fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if len(policies) > 0 {
		cfg.Policies = policies
	}
	if len(sigmaPaths) > 0 {
		cfg.Sigma.Paths, cfg.Sigma.CustomDir = sigmaPaths, ""
	}
	if *evPath == "" {
		*evPath = cfg.Events.Path
	}
	if *evPath == "" || *evPath == "-" {
		return errors.New("no event file: pass -events")
	}
	rs, d := cfg.BuildRules(loadModes(cfg), loadExceptions(cfg))
	for _, e := range d.PolicyErrors {
		fmt.Println("policy error:", e)
	}
	if len(d.Sigma.Failed) > 0 {
		fmt.Printf("%d Sigma rules failed to load (see `tempeh check`)\n", len(d.Sigma.Failed))
	}

	type change struct {
		ev       events.Event
		was, now engine.Action
		reason   string
	}
	recorded := map[engine.Action]int{}
	simulated := map[engine.Action]int{}
	transitions := map[string]int{}
	var changes []change
	total, banned := 0, 0

	err = events.ReadFile(*evPath, func(ev events.Event) error {
		total++
		if ev.Ban != "" { // bans are not rules; replaying them says nothing
			banned++
			return nil
		}
		req := ev.Request
		status := req.Status
		req.Status = 0
		nd := rs.Evaluate(&req)
		req.Status = status
		rs.EvaluateResponse(&req, &nd)

		recorded[ev.Decision.Action]++
		simulated[nd.Action]++
		if nd.Action != ev.Decision.Action {
			transitions[string(ev.Decision.Action)+" → "+string(nd.Action)]++
			changes = append(changes, change{ev, ev.Decision.Action, nd.Action, nd.Reason})
		}
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Printf("replayed %d events from %s (%d banned requests excluded)\n\n", total, *evPath, banned)
	w := table()
	fmt.Fprintln(w, "ACTION\tRECORDED\tSIMULATED")
	for _, a := range []engine.Action{engine.ActionAllow, engine.ActionChallenge, engine.ActionTarpit, engine.ActionLabyrinth, engine.ActionBlock} {
		fmt.Fprintf(w, "%s\t%d\t%d\n", a, recorded[a], simulated[a])
	}
	w.Flush()

	fmt.Printf("\n%d decisions would change\n", len(changes))
	keys := make([]string, 0, len(transitions))
	for k := range transitions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %-18s %d\n", k, transitions[k])
	}

	stats := rs.Stats()
	sort.SliceStable(stats, func(i, j int) bool { return stats[i].Hits > stats[j].Hits })
	fmt.Println("\nTop matching rules:")
	w = table()
	fmt.Fprintln(w, "  HITS\tMODE\tSOURCE\tID\tTITLE")
	for i, s := range stats {
		if i == 15 || s.Hits == 0 {
			break
		}
		fmt.Fprintf(w, "  %d\t%s\t%s\t%s\t%s\n", s.Hits, s.Mode, s.Source, short(s.ID, 36), short(s.Title, 50))
	}
	w.Flush()

	if len(changes) > 0 && *examples > 0 {
		fmt.Println("\nExamples:")
		w = table()
		for i, c := range changes {
			if i == *examples {
				break
			}
			r := c.ev.Request
			fmt.Fprintf(w, "  %s\t%s → %s\t%s\t%s %s\t%s\n", r.ID, c.was, c.now, r.ClientIP, r.Method, short(r.URI(), 50), short(c.reason, 40))
		}
		w.Flush()
	}
	fmt.Println("\nNote: replay uses each client's recorded behaviour counters and reputation;")
	fmt.Println("reputation built from the new decisions is not re-simulated.")
	return nil
}
