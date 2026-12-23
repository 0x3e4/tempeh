package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/edgepush"
)

const edgePushUsage = `usage: tempeh ctl edge-push         the bans for the list at the CDN, those held back, and how the list is
       tempeh ctl edge-push sync    look at the CDN's list now`

func (c *ctl) edgePush(args []string) error {
	const path = "/v1/edge-push"
	var rep edgepush.Report
	switch {
	case len(args) == 0:
		return c.get(path, &rep, func() { printEdgePush(&rep) })
	case len(args) == 1 && args[0] == "sync":
		c.timeout = 7 * time.Minute // a long list takes many requests
		if err := c.do("POST", path+"/sync", nil, &rep); err != nil {
			return err
		}
		if !c.json {
			printEdgePush(&rep)
		}
		return nil
	}
	return errors.New(edgePushUsage)
}

// edgePushLine is how edge_push stands, on one line.
func edgePushLine(rep *edgepush.Report) string {
	if rep.Mode == edgepush.ModeOff {
		return "edge push: off (edge_push.mode in tempeh.yaml)"
	}
	held := 0
	for _, n := range rep.Held {
		held += n
	}
	line := fmt.Sprintf("edge push: %s, %s: %d bans for its list, %d held back", clean(rep.Mode), clean(rep.Provider), rep.Total, held)
	l := rep.Look
	switch {
	case l == nil:
		return line + "; the list was not looked at yet"
	case l.Error != "":
		line += "; the list cannot be used: " + clean(l.Error)
		if l.Example != "" {
			line += " (one is " + clean(l.Example) + ")"
		}
	default:
		line += fmt.Sprintf("; the list %s holds %d of tempeh's, %d to add, %d to take off", clean(l.List), l.Entries, l.Add, l.Remove)
	}
	line += ", looked at " + local(l.Checked)
	if l.Node != "" {
		line += " by " + clean(l.Node)
	}
	return line
}

func local(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

// nextTry is when the next one is; zero: as soon as one may be.
func nextTry(t time.Time) string {
	if t.IsZero() {
		return "; next try soon"
	}
	return "; next try " + local(t)
}

// edgeRuleOff is what lets in at once who is on the list l.
func edgeRuleOff(l *edgepush.Check) string {
	return "to let them in now, switch off the rule that uses the list at " + edgepush.NameOf(l.CDN)
}

// edgePushNotes is what there is to know beside edgePushLine, a line each:
// what does not go as it should, and lists that are to be emptied.
func edgePushNotes(rep *edgepush.Report) []string {
	var out []string
	overdue := func(l *edgepush.Check) {
		if l.Overdue > 0 {
			least := ""
			if l.Error != "" {
				least = "at least " // it may not have been read to its end
			}
			out = append(out, fmt.Sprintf("%s%d on the list %s are still refused though their bans are over, the first since %s; %s", least, l.Overdue, clean(l.List), local(l.Oldest), edgeRuleOff(l)))
		}
	}
	if rep.Look != nil {
		overdue(rep.Look)
	}
	for i := range rep.Old {
		l := &rep.Old[i]
		name := clean(l.List)
		if name == "" {
			name = clean(l.ID)
		}
		line := fmt.Sprintf("the list %s may still hold %d of tempeh's", name, l.Entries)
		switch {
		case l.Error != "":
			line += ", which stay there: " + clean(l.Error)
		case l.Entries == 0 && !l.Checked.IsZero():
			// A change whose answer was lost may come about late.
			line = "the list " + name + " holds none of tempeh's any more, and is looked at again before it is forgotten: " + local(l.Next)
		case rep.Mode == edgepush.ModeOn:
			line += ", which are being taken off"
		case rep.EmptyFrom.IsZero():
			line += ", which another worker keeps or takes off"
		case rep.EmptyFrom.After(time.Now()):
			line += ", which are taken off from " + local(rep.EmptyFrom) + " on"
		default:
			line += ", which are being taken off"
		}
		out = append(out, line)
		overdue(l)
	}
	for _, w := range []struct {
		what string
		*edgepush.Writes
	}{{"nothing is taken off the list", rep.Removals}, {"no ban is added to the list", rep.Adds}} {
		if w.Writes != nil && w.Error != "" {
			out = append(out, fmt.Sprintf("%s since %s: %s%s", w.what, local(w.Since), clean(w.Error), nextTry(w.Next)))
		}
	}
	if rep.Open != nil {
		out = append(out, edgepush.NameOf(rep.Provider)+" has not finished a change of "+local(rep.Open.Since)+"; the next one waits for it")
	}
	if len(rep.Unproven) > 0 {
		out = append(out, "only bans a person made are for the list: "+unprovenCDNs(rep.Unproven)+"; it counts once a request came with the proof")
	}
	if rep.Differs && rep.Look != nil {
		out = append(out, clean(rep.Look.Node)+" keeps the list with other settings than this worker has: reload it")
	}
	return out
}

// unprovenCDNs says what the CDNs named let others do, and what helps.
func unprovenCDNs(names []string) string {
	all := clean(strings.Join(names, ", "))
	return "anyone with an account at " + all + " can send requests that seem to come from someone else, and get that person banned; name " + all +
		" in trusted_proxies, with proxy_proof and require: true"
}

// edgeLine is what to say after a ban was lifted, or everyone let in: the CDN
// may go on refusing. A line for each list, "" when it does not.
func edgeLine(rep *edgepush.Report, everyone bool) string {
	if rep == nil {
		return ""
	}
	lists := rep.Old
	if rep.Mode == edgepush.ModeOn && rep.Look != nil {
		lists = append([]edgepush.Check{*rep.Look}, lists...)
	}
	var out []string
	for _, l := range lists {
		if l.Entries == 0 {
			continue
		}
		on := fmt.Sprintf("the CDN refuses the %d on its list %s before they get here", l.Entries, clean(l.List))
		switch {
		case everyone:
			on += ", during a bypass too; " + edgeRuleOff(&l)
		case rep.Removals != nil && rep.Removals.Error != "":
			on += ", and nothing is taken off it just now: " + clean(rep.Removals.Error) + nextTry(rep.Removals.Next) + "; " + edgeRuleOff(&l)
		case l.Blind:
			on += ", and tempeh cannot read it just now: " + clean(l.Error) + nextTry(l.Next) + "; " + edgeRuleOff(&l)
		case rep.Open != nil:
			on += "; one whose ban was lifted is taken off once " + edgepush.NameOf(l.CDN) + " has finished a change of " + local(rep.Open.Since) + "; " + edgeRuleOff(&l)
		case rep.Mode != edgepush.ModeOn && (rep.EmptyFrom.IsZero() || rep.EmptyFrom.After(time.Now())):
			on += ", and this worker takes nobody off it yet; " + edgeRuleOff(&l)
		default:
			on += "; one whose ban was lifted is taken off in a few minutes"
		}
		out = append(out, on)
	}
	return strings.Join(out, "\n")
}

// edgeHint prints edgeLine. That it cannot be had is no failure: what was
// asked for is done.
func (c *ctl) edgeHint(everyone bool) {
	var st struct {
		EdgePush *edgepush.Report `json:"edge_push"`
	}
	if c.json || c.do("GET", "/v1/status", nil, &st) != nil {
		return
	}
	if line := edgeLine(st.EdgePush, everyone); line != "" {
		fmt.Println(line)
	}
}

// heldWhy says why bans are held back, for a person.
var heldWhy = map[string]string{
	edgepush.WhyNoAddress: "of a fingerprint or a swarm: the list holds addresses",
	edgepush.WhySource:    "left out by edge_push.sources",
	edgepush.WhyShort:     "for less than edge_push.min_ttl",
	edgepush.WhyWide:      "wider than an IPv4 /16 or an IPv6 /32",
	edgepush.WhyNotPublic: "not on the internet",
	edgepush.WhyProtected: "a proxy, a CDN, or in edge_push.never, kernel.never_escalate or dashboard.mcp.allow_from",
	edgepush.WhySignedIn:  "the dashboard was used from there in the last day",
	edgepush.WhyNoIPv6:    "of IPv6 addresses, and edge_push.aws_waf names no set for them (ipv6_set)",
	edgepush.WhyUnproven:  "not made by a person, and before every CDN proved who its clients are (proxy_proof)",
	edgepush.WhyCovered:   "inside another ban that lasts as long and comes first",
	edgepush.WhyCrowded:   "one of many in the same IPv6 /48",
	edgepush.WhyFull:      "beyond edge_push.max_entries",
}

// onList says whether a ban for the list is on it; nil: that is not known.
func onList(on *bool) string {
	switch {
	case on == nil:
		return "not known"
	case *on:
		return "yes"
	}
	return "not yet"
}

func printEdgePush(rep *edgepush.Report) {
	fmt.Println(edgePushLine(rep))
	for _, l := range edgePushNotes(rep) {
		fmt.Println("  " + l)
	}
	if len(rep.Entries) > 0 {
		fmt.Println()
		w := table()
		there := rep.Mode == edgepush.ModeOn
		head := "FOR THE LIST\tBAN\tMADE BY\tUNTIL"
		if there {
			head += "\tON IT"
		}
		fmt.Fprintln(w, head)
		for _, e := range rep.Entries {
			until := "lifted"
			if !e.Until.IsZero() {
				until = e.Until.Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s", e.Prefix, clean(e.Ban), clean(e.Source), until)
			if there {
				fmt.Fprint(w, "\t", onList(e.OnList))
			}
			fmt.Fprintln(w)
		}
		w.Flush()
	}
	if len(rep.HeldBans) > 0 {
		fmt.Println()
		w := table()
		fmt.Fprintln(w, "HELD BACK\tBAN\tWHY")
		for _, h := range rep.HeldBans {
			why := heldWhy[h.Why]
			if why == "" {
				why = clean(h.Why)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", short(h.Value, 60), clean(h.Ban), why)
		}
		w.Flush()
	}
}
