package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

const ruleHubUsage = `usage: tempeh ctl rule-hub                                   what is shared, and with whom
       tempeh ctl rule-hub on -host HOST [-name NAME] [-packs a,b]
       tempeh ctl rule-hub off
       tempeh ctl rule-hub add NODE                         a connection code for another tempeh, shown once
       tempeh ctl rule-hub rm NODE                          take it back`

func (c *ctl) ruleHub(args []string) error {
	const path = "/v1/rule-hub"
	var rep api.RuleHubView
	if len(args) == 0 {
		return c.get(path, &rep, func() { printRuleHub(&rep) })
	}
	sub, args := args[0], args[1:]
	switch {
	case sub == "on":
		fs := flag.NewFlagSet("rule-hub on", flag.ExitOnError)
		var hub rulesource.Hub
		fs.StringVar(&hub.Host, "host", "", "the name the nodes ask this tempeh under, such as rules.example.com")
		fs.StringVar(&hub.Name, "name", "", "what a node calls this tempeh's rules (default hub)")
		packs := fs.String("packs", "", "share only these packs, separated by commas")
		fs.Parse(args)
		if hub.Host == "" || fs.NArg() > 0 {
			return errors.New(ruleHubUsage)
		}
		if *packs != "" {
			hub.Packs = strings.Split(*packs, ",")
		}
		if err := c.do("PUT", path, hub, &rep); err != nil {
			return err
		}
	case sub == "off" && len(args) == 0:
		if err := c.do("DELETE", path, nil, &rep); err != nil {
			return err
		}
	case sub == "add" && len(args) == 1:
		var made api.RuleHubJoin
		if err := c.do("POST", path+"/nodes", map[string]string{"name": args[0]}, &made); err != nil {
			return err
		}
		if !c.json {
			// The code alone on stdout, to pipe on.
			fmt.Fprintf(os.Stderr, "On %s: tempeh ctl rule-sources add NAME -join CODE. It is not shown again.\n", clean(made.Node.Name))
			fmt.Println(clean(made.Code))
		}
		return nil
	case sub == "rm" && len(args) == 1:
		asJSON := c.json
		c.json = false // read here, not printed
		err := c.do("GET", path, nil, &rep)
		if c.json = asJSON; err != nil {
			return err
		}
		id := ""
		for _, n := range rep.Nodes {
			if n.ID == args[0] || strings.EqualFold(n.Name, args[0]) {
				id = n.ID
			}
		}
		if id == "" {
			return fmt.Errorf("no node is named %s", args[0])
		}
		if err := c.do("DELETE", path+"/nodes/"+url.PathEscape(id), nil, &rep); err != nil {
			return err
		}
	default:
		return errors.New(ruleHubUsage)
	}
	if !c.json {
		printRuleHub(&rep)
	}
	return nil
}

func printRuleHub(rep *api.RuleHubView) {
	if !rep.On {
		fmt.Println("no rules are shared; `tempeh ctl rule-hub on -host HOST` shares your own with your other tempehs")
		if len(rep.Offers) > 0 {
			fmt.Println("there are:", hubPackList(rep.Offers, false))
		}
	} else {
		fmt.Println("shared at", clean(rep.URL))
		fmt.Println("signed with", clean(rep.Key))
		if rep.Number == 0 {
			fmt.Println("nothing published yet")
		} else {
			fmt.Printf("published %s: %s\n", rep.Created.Local().Format("2006-01-02 15:04"), hubPackList(rep.Packs, false))
		}
		if left := hubPackList(rep.Offers, true); left != "" {
			fmt.Println("not shared:", left)
		}
	}
	if rep.Error != "" {
		fmt.Println("error:", clean(rep.Error))
	}
	if len(rep.Nodes) == 0 {
		return
	}
	w := table()
	fmt.Fprintln(w, "NODE\tRULES\tASKED\tADDED\tBY")
	for _, n := range rep.Nodes {
		has, asked := "behind", "never"
		if n.Current {
			has = "current"
		}
		if !n.Seen.IsZero() {
			asked = n.Seen.Local().Format("2006-01-02 15:04")
		} else {
			has = "none"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", clean(n.Name), has, asked, n.Added.Local().Format("2006-01-02"), clean(n.By))
	}
	w.Flush()
}

// hubPackList names packs with their rules; left: only those not shared.
func hubPackList(packs []api.RuleHubPack, left bool) string {
	var out []string
	for _, p := range packs {
		if !left || !p.Shared {
			out = append(out, fmt.Sprintf("%s (%d)", clean(p.Name), p.Rules))
		}
	}
	return strings.Join(out, ", ")
}
