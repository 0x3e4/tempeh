package main

import (
	"cmp"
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
       tempeh ctl rule-hub on -host HOST [-name NAME] [-packs a,b] [-inbox]
       tempeh ctl rule-hub off
       tempeh ctl rule-hub add NODE                         a connection code for another tempeh, shown once
       tempeh ctl rule-hub rm NODE                          take it back
       tempeh ctl rule-hub show ID                          a rule a node sent (-inbox), which waits
       tempeh ctl rule-hub take ID [-mode shadow|enforce|off|keep] [-yes]
       tempeh ctl rule-hub reject ID [-note TEXT]           the note goes to the node`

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
		fs.BoolVar(&hub.Inbox, "inbox", false, "take rules from the nodes: they wait here until someone takes them")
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
	case (sub == "show" || sub == "take" || sub == "reject") && len(args) > 0:
		id, rest := splitArg(args)
		fs := flag.NewFlagSet("rule-hub "+sub, flag.ExitOnError)
		req := api.RuleHubDecision{Take: sub == "take"}
		yes := false
		if sub == "take" {
			fs.BoolVar(&yes, "yes", false, "also one that lets requests through, lowers the score or reports clients")
			fs.StringVar(&req.Mode, "mode", "", "the mode it runs in here (default keep: a new rule in shadow, one it replaces as that ran)")
		}
		if sub == "reject" {
			fs.StringVar(&req.Note, "note", "", "why, for the node")
		}
		fs.Parse(rest)
		if id == "" || fs.NArg() > 0 {
			return errors.New(ruleHubUsage)
		}
		asJSON := c.json
		c.json = false // read here, not printed
		err := c.do("GET", path, nil, &rep)
		if c.json = asJSON; err != nil {
			return err
		}
		v, err := hubRule(rep.Waiting, id)
		if err != nil {
			return err
		}
		if sub == "show" {
			printHubRule(v)
			return nil
		}
		// Another version has another ID, the rule's own id has not: it would
		// take one nobody looked at.
		if v.ID != id {
			return fmt.Errorf("name it by the ID that `tempeh ctl rule-hub show %s` ends with: it is that version's alone", clean(v.Rule))
		}
		if sub == "take" && len(v.Asks) > 0 && !yes {
			for _, a := range v.Asks {
				fmt.Fprintln(os.Stderr, "look:", hubAsks[a])
			}
			return errors.New("not taken yet: once more with -yes")
		}
		req.Hash = v.Hash
		if err := c.do("POST", path+"/inbox/"+url.PathEscape(v.ID), req, &rep); err != nil {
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

// hubRule finds a rule that waits, by its id here or the rule's own when
// only one node sent such a one.
func hubRule(waiting []api.RuleHubSent, id string) (*api.RuleHubSent, error) {
	var found *api.RuleHubSent
	for i := range waiting {
		switch v := &waiting[i]; {
		case v.ID == id:
			return v, nil
		case v.Rule == id && found != nil:
			return nil, fmt.Errorf("several nodes sent a rule %s: name it by the ID that `tempeh ctl rule-hub` lists", id)
		case v.Rule == id:
			found = v
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no rule %s waits", id)
	}
	return found, nil
}

// hubAsks says what a rule would do besides watching and refusing.
var hubAsks = map[string]string{
	"allow":   "it lets requests through (action: allow)",
	"lowers":  "it lowers the score",
	"reports": "it reports clients to AbuseIPDB",
}

func printHubRule(v *api.RuleHubSent) {
	fmt.Printf("%s, from the node %s, %s\n", clean(v.Rule), clean(v.Node), v.At.Local().Format("2006-01-02 15:04"))
	if v.Note != "" {
		fmt.Println("note:", clean(v.Note))
	}
	for _, a := range v.Asks {
		fmt.Println("look:", hubAsks[a])
	}
	if v.Why != "" {
		fmt.Println("cannot be taken:", clean(v.Why))
	}
	if v.Local {
		fmt.Println("taken, it runs here only: the pack added is not shared")
	}
	fmt.Printf("\n%s\n", clean2(v.YAML))
	if v.Replaces {
		fmt.Printf("\nin place of the one here, in %s:\n%s\n", cmp.Or(v.Mode, "no mode, as it does not load"), cmp.Or(clean2(v.Diff), "too long to show what changes: compare the two"))
	}
	fmt.Printf("\nthis version: tempeh ctl rule-hub take|reject %s\n", v.ID)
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
	if n := len(rep.Waiting); n > 0 {
		defer func() {
			fmt.Printf("\n%d sent by nodes, waiting: tempeh ctl rule-hub show|take|reject ID\n", n)
			w := table()
			fmt.Fprintln(w, "ID\tRULE\tNODE\tSENT\tTITLE")
			for _, v := range rep.Waiting {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", v.ID, clean(v.Rule), clean(v.Node), v.At.Local().Format("2006-01-02 15:04"), short(v.Title, 60))
			}
			w.Flush()
		}()
	} else if rep.Inbox {
		fmt.Println("rules are taken from the nodes; none waits")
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
