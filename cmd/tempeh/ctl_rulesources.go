package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

const ruleSourcesUsage = `usage: tempeh ctl rule-sources                              what is subscribed to, and the changes that wait
       tempeh ctl rule-sources add tempeh [-packs a,b] [-trust full]
       tempeh ctl rule-sources add community [-packs a,b]   rules others contributed
       tempeh ctl rule-sources add NAME -url URL -key KEY [-packs a,b] [-trust full]
       tempeh ctl rule-sources add NAME -join CODE [-packs a,b] [-trust full]
                                                            the rules of another tempeh of yours (rule-hub); -: the code comes on stdin
       tempeh ctl rule-sources rejoin NAME CODE             with a new code of the same one
       tempeh ctl rule-sources rm NAME
       tempeh ctl rule-sources sync NAME                    look at the source now
       tempeh ctl rule-sources diff RULE                    the change of a rule that waits
       tempeh ctl rule-sources take|keep RULE               take it, or keep the rule as it is
       tempeh ctl rule-sources send NAME RULE [-note TEXT] [-yes]
                                                            a rule of your own to a rule hub, which may take it;
                                                            without -yes only shows what would be sent`

func (c *ctl) ruleSources(args []string) error {
	const path = "/v1/rule-sources"
	var rep api.RuleSources
	c.timeout = 4 * time.Minute // a download, or waiting for another worker's
	if len(args) == 0 {
		return c.get(path, &rep, func() { printRuleSources(&rep) })
	}
	sub, args := args[0], args[1:]
	name, rest := splitArg(args)
	if name == "" {
		return errors.New(ruleSourcesUsage)
	}
	at := path + "/" + url.PathEscape(name)
	switch sub {
	case "add":
		fs := flag.NewFlagSet("rule-sources add", flag.ExitOnError)
		src := rulesource.Source{Name: name}
		fs.StringVar(&src.URL, "url", "", "the published file")
		fs.StringVar(&src.Key, "key", "", "the publisher's public key")
		fs.StringVar(&src.Trust, "trust", "", "review (the default) or full")
		packs := fs.String("packs", "", "only these packs, separated by commas")
		join := fs.String("join", "", "the connection code of a rule hub")
		fs.Parse(rest)
		if *packs != "" {
			src.Packs = strings.Split(*packs, ",")
		}
		code, err := joinCode(*join)
		if err != nil {
			return err
		}
		if src.URL == "" && src.Key == "" && code == "" {
			src.Name, src.Preset = "", name
		}
		if err := c.do("POST", path, api.RuleSourceRequest{Source: src, Join: code}, &rep); err != nil {
			return err
		}
	case "rejoin":
		if len(rest) != 1 {
			return errors.New(ruleSourcesUsage)
		}
		code, err := joinCode(rest[0])
		if err != nil {
			return err
		}
		if err := c.do("PUT", at, api.RuleSourceRequest{Join: code}, &rep); err != nil {
			return err
		}
	case "rm":
		if err := c.do("DELETE", at, nil, &rep); err != nil {
			return err
		}
	case "sync":
		if err := c.do("POST", at+"/sync", nil, &rep); err != nil {
			return err
		}
	case "send":
		rule, rest := splitArg(rest)
		fs := flag.NewFlagSet("rule-sources send", flag.ExitOnError)
		note := fs.String("note", "", "what it is for, for whoever decides on it")
		yes := fs.Bool("yes", false, "send it")
		fs.Parse(rest)
		if rule == "" || fs.NArg() > 0 {
			return errors.New(ruleSourcesUsage)
		}
		at += "/send/" + url.PathEscape(rule)
		var p api.RuleSendPreview
		asJSON := c.json
		c.json = asJSON && !*yes
		err := c.do("GET", at, nil, &p)
		if c.json = asJSON; err != nil {
			return err
		}
		if !asJSON {
			fmt.Printf("to %s: this, the note and the token of this tempeh, nothing else\n\n%s\n\n", clean(p.URL), clean2(p.YAML))
			if len(p.Named) > 0 {
				fmt.Println("it names:", clean(strings.Join(p.Named, ", ")))
			}
		}
		switch {
		case p.Why != "":
			return errors.New(p.Why)
		case len(p.Own) > 0:
			return fmt.Errorf("not sent: the rule names what is this tempeh's own (%s)", clean(strings.Join(p.Own, ", ")))
		case !*yes:
			if !asJSON {
				fmt.Println("not sent yet: once more with -yes")
			}
			return nil
		}
		if err := c.do("POST", at, api.RuleSend{Hash: p.Hash, Note: *note}, &rep); err != nil {
			return err
		}
	case "diff", "take", "keep":
		asJSON := c.json
		c.json = false // read here, not printed
		err := c.do("GET", path, nil, &rep)
		if c.json = asJSON; err != nil {
			return err
		}
		src, ch := waiting(&rep, name)
		if ch == nil {
			return fmt.Errorf("no change of the rule %s waits", name)
		}
		if sub == "diff" {
			fmt.Printf("%s, from %s: %s\n\n- in force:\n%s\n", clean(ch.ID), src, ch.Kind, clean2(ch.Old))
			if ch.New != "" {
				fmt.Printf("+ new:\n%s\n", clean2(ch.New))
			}
			return nil
		}
		if err := c.do("POST", path+"/"+url.PathEscape(src)+"/changes/"+url.PathEscape(ch.ID),
			api.RuleDecision{Hash: ch.Hash, Take: sub == "take"}, &rep); err != nil {
			return err
		}
	default:
		return errors.New(ruleSourcesUsage)
	}
	if !c.json {
		printRuleSources(&rep)
	}
	return nil
}

// contribute shows a rule as a file for the community. tempeh sends it
// nowhere: the person opens the address, or copies the file.
func (c *ctl) contribute(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: tempeh ctl contribute <rule-id>")
	}
	var p api.RuleContribution
	if err := c.do("GET", "/v1/rules/"+url.PathEscape(args[0])+"/contribution", nil, &p); err != nil || c.json {
		return err
	}
	fmt.Printf("rules/community/%s:\n\n%s\n", clean(p.File), clean2(p.YAML))
	if len(p.Named) > 0 {
		fmt.Println("it names:", clean(strings.Join(p.Named, ", ")))
	}
	switch {
	case len(p.Own) > 0:
		return fmt.Errorf("not for everyone: the rule names what is this tempeh's own (%s)", clean(strings.Join(p.Own, ", ")))
	case p.Why != "":
		return fmt.Errorf("it would not be taken: %s", clean(p.Why))
	}
	fmt.Println("nothing was sent. Everyone can read what you put there. To open it as a pull request of yours:")
	if !p.Filled {
		fmt.Println("(the rule is too long for the address: paste the file)")
	}
	fmt.Println(clean(p.URL))
	return nil
}

// joinCode is a connection code as given, or from stdin for -: there it is
// in no shell's history and no list of processes.
func joinCode(s string) (string, error) {
	if s != "-" {
		return s, nil
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<10))
	if err == nil && len(strings.TrimSpace(string(b))) == 0 {
		err = errors.New("no connection code on stdin")
	}
	return strings.TrimSpace(string(b)), err
}

func waiting(rep *api.RuleSources, id string) (source string, ch *api.RuleChange) {
	for i := range rep.Sources {
		for j := range rep.Sources[i].Changes {
			if rep.Sources[i].Changes[j].ID == id {
				return rep.Sources[i].Name, &rep.Sources[i].Changes[j]
			}
		}
	}
	return "", nil
}

// clean2 is clean for text of several lines.
func clean2(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = "  " + clean(lines[i])
	}
	return strings.Join(lines, "\n")
}

// releaseText is a release's number, or its time for a hub's: they are
// numbered by it.
func releaseText(n int64) string {
	if n < 1e9 {
		return strconv.FormatInt(n, 10)
	}
	return time.Unix(n, 0).Local().Format("2006-01-02 15:04")
}

func printRuleSources(rep *api.RuleSources) {
	if len(rep.Sources) == 0 {
		fmt.Println("no rule sources; `tempeh ctl rule-sources add tempeh` subscribes to tempeh's own rules, `add community` to those others contributed")
		return
	}
	w := table()
	fmt.Fprintln(w, "SOURCE\tRELEASE\tRULES\tWAITING\tTRUST\tCHECKED\tERROR")
	for _, s := range rep.Sources {
		checked := "never"
		if !s.Checked.IsZero() {
			checked = s.Checked.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\t%s\n", s.Name, releaseText(s.Release), s.Rules, len(s.Changes), s.Trust, checked, clean(s.Error))
	}
	w.Flush()
	for _, s := range rep.Sources {
		for _, ch := range s.Changes {
			fmt.Printf("waiting: %s (%s) %s\n", clean(ch.ID), ch.Kind, short(ch.Title, 80))
		}
		for _, r := range s.Refused {
			fmt.Printf("not taken: %s%s: %s\n", clean(r.Pack), clean(r.ID), clean(r.Why))
		}
		for _, r := range s.Sent {
			fmt.Printf("sent: %s, %s", clean(r.Rule), r.State)
			if r.Note != "" {
				fmt.Printf(": %s", clean(r.Note))
			}
			fmt.Println()
		}
		for _, id := range s.Own {
			fmt.Printf("yours runs instead: %s\n", clean(id))
		}
	}
}
