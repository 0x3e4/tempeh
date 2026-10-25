package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
)

// splitArg separates a leading positional argument from flags, so both
// "cmd ARG -flag x" and "cmd -flag x ARG" work.
func splitArg(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func (c *ctl) ruleMode(args []string) error {
	id, args := splitArg(args)
	fs := flag.NewFlagSet("rule", flag.ExitOnError)
	mode := fs.String("mode", "", "enforce, shadow, off, or default (remove the override)")
	fs.Parse(args)
	if id == "" {
		id = fs.Arg(0)
	}
	if id == "" || *mode == "" {
		return errors.New("usage: tempeh ctl rule <id> -mode enforce|shadow|off|default")
	}
	m := *mode
	if m == "default" {
		m = ""
	}
	var st engine.RuleStat
	if err := c.do("PATCH", "/v1/rules/"+url.PathEscape(id), api.ModeRequest{Mode: m}, &st); err != nil || c.json {
		return err
	}
	fmt.Printf("%s (%s) is now %s\n", st.ID, st.Source, st.Mode)
	return nil
}

func (c *ctl) sigma(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tempeh ctl sigma ls | test <file> | add <file> [-mode m] | rm <id>")
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "ls":
		var rules []api.CustomRule
		return c.get("/v1/sigma", &rules, func() {
			w := table()
			fmt.Fprintln(w, "ID\tMODE\tHITS\tLEVEL\tTITLE\tERROR")
			for _, r := range rules {
				mode := r.Mode
				if !r.Loaded {
					mode = "not loaded"
				}
				fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n", clean(r.ID), mode, r.Hits, clean(r.Level), short(r.Title, 50), clean(r.Error))
			}
			w.Flush()
		})
	case "rm":
		if len(args) != 1 {
			return errors.New("usage: tempeh ctl sigma rm <rule-id>")
		}
		if err := c.do("DELETE", "/v1/sigma/"+url.PathEscape(args[0]), nil, nil); err != nil {
			return err
		}
		fmt.Println("removed", args[0])
		return nil
	case "add", "test":
		file, args := splitArg(args)
		fs := flag.NewFlagSet("sigma "+sub, flag.ExitOnError)
		mode := fs.String("mode", "shadow", "initial mode: shadow, enforce, off, or rule (from the rule's status)")
		samples := fs.Int("samples", 20, "matching requests to show (test)")
		fs.Parse(args)
		if file == "" {
			file = fs.Arg(0)
		}
		if file == "" {
			return fmt.Errorf("usage: tempeh ctl sigma %s <rule.yml>", sub)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if sub == "test" {
			return c.sigmaTest(data, *samples)
		}
		var st engine.RuleStat
		if err := c.do("POST", "/v1/sigma?mode="+url.QueryEscape(*mode), data, &st); err != nil || c.json {
			return err
		}
		fmt.Printf("loaded %s %q: mode %s, %s %d\n", st.ID, st.Title, st.Mode, st.Action, st.Score)
		if st.Mode == engine.ModeShadow {
			fmt.Printf("watch it with `tempeh ctl events -rule %s`, enforce with `tempeh ctl rule %s -mode enforce`\n", st.ID, st.ID)
		}
		return nil
	}
	return fmt.Errorf("unknown sigma command %q", sub)
}

func (c *ctl) sigmaTest(data []byte, samples int) error {
	var res api.TestResult
	if err := c.do("POST", fmt.Sprintf("/v1/sigma/test?samples=%d", samples), data, &res); err != nil || c.json {
		return err
	}
	fmt.Printf("%s %q (%s, score %d)\n", res.Rule.ID, res.Rule.Title, res.Rule.Level, res.Rule.Score)
	fmt.Printf("matches %d of %d recent requests\n", res.Matched, res.Checked)
	if len(res.Samples) > 0 {
		w := table()
		fmt.Fprintln(w, "\nTIME\tID\tCLIENT\tSTATUS\tRECORDED\tREQUEST")
		for _, m := range res.Samples {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s %s\n", m.Time.Local().Format("15:04:05"), m.ID, m.ClientIP, m.Status, m.Action, short(m.Method, 16), short(m.URI, 60))
		}
		w.Flush()
	}
	fmt.Println("\nnote:", res.Note)
	return nil
}

func (c *ctl) stats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	window := fs.String("window", "1h", "time window, e.g. 15m, 6h, 1d")
	top := fs.Int("top", 10, "rows per table")
	fs.Parse(args)
	q := url.Values{"window": {*window}, "top": {fmt.Sprint(*top)}}
	var rep stats.Report
	return c.get("/v1/stats?"+q.Encode(), &rep, func() {
		t := rep.Totals
		fmt.Printf("%s – %s: %d requests, %d allowed, %d tarpitted, %d blocked (%d by bans), %d shadow blocks\n",
			rep.From.Local().Format("15:04"), rep.To.Local().Format("15:04"),
			t["requests"], t["allow"], t["tarpit"], t["block"], t["banned"], t["shadow_block"])
		section := func(title string, rows []stats.KV) {
			if len(rows) == 0 {
				return
			}
			fmt.Printf("\n%s\n", title)
			w := table()
			for _, r := range rows {
				fmt.Fprintf(w, "  %d\t%s\n", r.Count, short(r.Key, 80))
			}
			w.Flush()
		}
		section("Categories", rep.Categories)
		section("Top blocked clients", rep.Top[stats.BlockedClients])
		section("Top rules", rep.Top[stats.Rules])
		section("Top blocked paths", rep.Top[stats.BlockedPaths])
		section("Top JA4 fingerprints", rep.Top[stats.JA4])
	})
}

func (c *ctl) blocklist() error {
	var bl api.Blocklist
	return c.get("/v1/blocklist", &bl, func() {
		w := table()
		fmt.Fprintln(w, "PREFIX\tEXPIRES\tSOURCE\tREASON")
		for _, e := range bl.Entries {
			exp := "never"
			if !e.Expires.IsZero() {
				exp = time.Until(e.Expires).Round(time.Second).String()
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Prefix, exp, clean(e.Source), clean(e.Reason))
		}
		w.Flush()
		fmt.Printf("\n%d entries (version %d)\n", len(bl.Entries), bl.Version)
	})
}
