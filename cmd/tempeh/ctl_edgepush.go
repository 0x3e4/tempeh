package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/0x3e4/tempeh/internal/edgepush"
)

const edgePushUsage = `usage: tempeh ctl edge-push         the bans a list at the CDN would hold, and those held back
       tempeh ctl edge-push sync    look at the CDN's list now`

func (c *ctl) edgePush(args []string) error {
	const path = "/v1/edge-push"
	var rep edgepush.Report
	switch {
	case len(args) == 0:
		return c.get(path, &rep, func() { printEdgePush(&rep) })
	case len(args) == 1 && args[0] == "sync":
		c.timeout = 7 * time.Minute // the look itself, or waiting for another worker's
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
	default:
		line += fmt.Sprintf("; the list %s holds %d of tempeh's", clean(l.List), l.Entries)
	}
	return line + ", looked at " + l.Checked.Local().Format("2006-01-02 15:04")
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
	edgepush.WhyCovered:   "inside another ban that lasts as long and comes first",
	edgepush.WhyFull:      "beyond edge_push.max_entries",
}

func printEdgePush(rep *edgepush.Report) {
	fmt.Println(edgePushLine(rep))
	if len(rep.Entries) > 0 {
		fmt.Println()
		w := table()
		fmt.Fprintln(w, "FOR THE LIST\tBAN\tMADE BY\tUNTIL")
		for _, e := range rep.Entries {
			until := "lifted"
			if !e.Until.IsZero() {
				until = e.Until.Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Prefix, clean(e.Ban), clean(e.Source), until)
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
