package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

const ruleSourcesUsage = `usage: tempeh ctl rule-sources                              what is subscribed to, and the changes that wait
       tempeh ctl rule-sources add tempeh [-packs a,b] [-trust full]
       tempeh ctl rule-sources add NAME -url URL -key KEY [-packs a,b] [-trust full]
       tempeh ctl rule-sources rm NAME
       tempeh ctl rule-sources sync NAME                    look at the source now
       tempeh ctl rule-sources diff RULE                    the change of a rule that waits
       tempeh ctl rule-sources take|keep RULE               take it, or keep the rule as it is`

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
		fs.Parse(rest)
		if *packs != "" {
			src.Packs = strings.Split(*packs, ",")
		}
		if src.URL == "" && src.Key == "" {
			src.Name, src.Preset = "", name
		}
		if err := c.do("POST", path, src, &rep); err != nil {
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

func printRuleSources(rep *api.RuleSources) {
	if len(rep.Sources) == 0 {
		fmt.Println("no rule sources; `tempeh ctl rule-sources add tempeh` subscribes to tempeh's own rules")
		return
	}
	w := table()
	fmt.Fprintln(w, "SOURCE\tRELEASE\tRULES\tWAITING\tTRUST\tCHECKED\tERROR")
	for _, s := range rep.Sources {
		checked := "never"
		if !s.Checked.IsZero() {
			checked = s.Checked.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%s\t%s\t%s\n", s.Name, s.Release, s.Rules, len(s.Changes), s.Trust, checked, clean(s.Error))
	}
	w.Flush()
	for _, s := range rep.Sources {
		for _, ch := range s.Changes {
			fmt.Printf("waiting: %s (%s) %s\n", clean(ch.ID), ch.Kind, short(ch.Title, 80))
		}
		for _, r := range s.Refused {
			fmt.Printf("not taken: %s%s: %s\n", clean(r.Pack), clean(r.ID), clean(r.Why))
		}
		for _, id := range s.Own {
			fmt.Printf("yours runs instead: %s\n", clean(id))
		}
	}
}
