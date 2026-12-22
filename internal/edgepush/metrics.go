package edgepush

import (
	"fmt"
	"io"
)

// WriteMetrics writes how it stands for Prometheus; nothing while it is
// off. Each worker says the same, so take the highest, not the sum; and the
// lowest of list_ok, as a worker with a token of its own looks for itself.
func (p *Pusher) WriteMetrics(w io.Writer) {
	rep := p.Report(false)
	if rep.Mode == ModeOff {
		return
	}
	gauge := func(name, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	gauge("tempeh_edge_push_entries", "Bans the CDN's list is to hold (edge_push).")
	fmt.Fprintf(w, "tempeh_edge_push_entries %d\n", rep.Total)
	gauge("tempeh_edge_push_held", "Bans held back from the CDN's list, by reason.")
	for _, why := range Whys {
		fmt.Fprintf(w, "tempeh_edge_push_held{reason=%q} %d\n", why, rep.Held[why])
	}
	if rep.Look == nil {
		return
	}
	ok := 1
	if rep.Look.Error != "" {
		ok = 0
	}
	gauge("tempeh_edge_push_list_ok", "Whether the CDN's list was there and tempeh's own at the last look (1) or not (0).")
	fmt.Fprintf(w, "tempeh_edge_push_list_ok %d\n", ok)
}
