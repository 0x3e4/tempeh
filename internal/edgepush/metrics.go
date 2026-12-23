package edgepush

import (
	"fmt"
	"io"
	"slices"
	"time"
)

// WriteMetrics writes how it stands for Prometheus; nothing while it is off
// and no list is left to be emptied. Each worker says the same but for the
// changes it asked for itself, so take the highest of the gauges, not the
// sum.
func (p *Pusher) WriteMetrics(w io.Writer) {
	rep := p.Report(false)
	if rep.Idle() {
		return
	}
	head := func(name, kind, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	if rep.Mode != ModeOff {
		head("tempeh_edge_push_entries", "gauge", "Bans the CDN's list is to hold (edge_push).")
		fmt.Fprintf(w, "tempeh_edge_push_entries %d\n", rep.Total)
		head("tempeh_edge_push_held", "gauge", "Bans held back from the CDN's list, by reason.")
		for _, why := range Whys {
			fmt.Fprintf(w, "tempeh_edge_push_held{reason=%q} %d\n", why, rep.Held[why])
		}
	}
	looks := rep.Old
	if rep.Look != nil {
		lists := List{ID: rep.Look.ID}.lists()
		if !slices.ContainsFunc(rep.Old, func(c Check) bool { return slices.Contains(lists, c.ID) }) { // a dry run's, while it is emptied
			looks = append(looks, *rep.Look)
		}
		ok := 1
		if rep.Look.Error != "" {
			ok = 0
		}
		head("tempeh_edge_push_list_ok", "gauge", "Whether the CDN's list was there and tempeh's own at the last look (1) or not (0).")
		fmt.Fprintf(w, "tempeh_edge_push_list_ok %d\n", ok)
	}
	if len(looks) > 0 {
		var sum Check
		for _, c := range looks {
			sum.Entries, sum.Add, sum.Remove, sum.Overdue = sum.Entries+c.Entries, sum.Add+c.Add, sum.Remove+c.Remove, sum.Overdue+c.Overdue
			if !c.Oldest.IsZero() && (sum.Oldest.IsZero() || c.Oldest.Before(sum.Oldest)) {
				sum.Oldest = c.Oldest
			}
		}
		age := time.Duration(0)
		if !sum.Oldest.IsZero() {
			age = max(p.now().Sub(sum.Oldest), 0)
		}
		head("tempeh_edge_push_listed", "gauge", "Entries of tempeh's on the CDN's lists.")
		fmt.Fprintf(w, "tempeh_edge_push_listed %d\n", sum.Entries)
		head("tempeh_edge_push_waiting", "gauge", "Changes the CDN's lists wait for: bans to add, entries to remove.")
		fmt.Fprintf(w, "tempeh_edge_push_waiting{op=\"add\"} %d\ntempeh_edge_push_waiting{op=\"remove\"} %d\n", sum.Add, sum.Remove)
		head("tempeh_edge_push_overdue", "gauge", "Entries still on the CDN's lists more than 10 minutes after they were to go.")
		fmt.Fprintf(w, "tempeh_edge_push_overdue %d\n", sum.Overdue)
		head("tempeh_edge_push_overdue_seconds", "gauge", "How long ago the first of them was to go.")
		fmt.Fprintf(w, "tempeh_edge_push_overdue_seconds %d\n", int(age.Seconds()))
	}
	if rep.Mode != ModeDryRun {
		head("tempeh_edge_push_writes_total", "counter", "Changes of the CDN's lists this worker asked for, by result.")
		for i, op := range []string{kindAdd, kindRemove} {
			for j, result := range []string{"taken", "refused"} {
				fmt.Fprintf(w, "tempeh_edge_push_writes_total{op=%q,result=%q} %d\n", op, result, p.writes[i][j].Load())
			}
		}
	}
}
