package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/pagescripts"
)

// pageScriptsFile keeps what the sites' pages load (page_scripts) next to
// the stats; "" with nowhere to keep it.
func pageScriptsFile(cfg *config.Config) string {
	if dir := historyDir(cfg); dir != "" {
		return filepath.Join(dir, "page-scripts.json")
	}
	return ""
}

// pageScriptsKeeper keeps the inventory in its file: with a cluster, the
// workers' common one is in Redis already (pagescripts.Shared), and the
// file is this worker's copy of it.
func pageScriptsKeeper(s *pagescripts.Store, file string) kept {
	return kept{what: "what the sites' pages load", file: file, state: s}
}

// newPageScripts makes the inventory: with a cluster, one for every
// worker, each writing its own fields. It is there even while
// page_scripts is off, so a reload turns it on.
func newPageScripts(cfg *config.Config, cl *cluster.Cluster, n *notify.Notifier, log *slog.Logger) *pagescripts.Store {
	var shared pagescripts.Shared
	if cl != nil {
		shared = cl.Set("pagescripts").Within(10 * time.Second)
	}
	s := pagescripts.NewStore(cfg.PageScripts, shared, cfg.Cluster.Node)
	s.OnNew = func(e pagescripts.Entry) {
		log.Warn("a site's pages load from a new origin", "host", e.Host, "kind", e.Kind, "origin", e.Origin)
		alertPageScript(cl, n, e)
	}
	s.OnFull = func(site string) {
		log.Warn("a site's page-scripts inventory is full: forged reports may be filling it", "host", site)
		alertPagesFull(cl, n, site)
	}
	return s
}

// alertPagesFull tells people that a host's inventory is full: once a day,
// whichever worker saw it first.
func alertPagesFull(cl *cluster.Cluster, n *notify.Notifier, site string) {
	if !n.Enabled(notify.PageScript) {
		return
	}
	if cl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		first, err := cl.Claim(ctx, "pagescripts:full:"+site, time.Now().Add(23*time.Hour))
		cancel()
		if err == nil && !first {
			return
		}
	}
	n.Notify(notify.Event{Kind: notify.PageScript, Severity: notify.Warning,
		Title: "Page-scripts inventory of " + notify.Untrusted(site, 200) + " is full",
		Lines: []string{
			"it holds " + strconv.Itoa(pagescripts.MaxEntries) + " origins: each new one pushes out an old one, the oldest with too few reports first",
			"forged reports may be filling it; real new origins are still listed and flagged",
			"to clear what no one marked known: forget the host's origins on the dashboard (System, status: Page scripts)",
		}})
}

// alertPageScript tells people of an origin new to a site's pages: once,
// whichever worker flagged it first.
func alertPageScript(cl *cluster.Cluster, n *notify.Notifier, e pagescripts.Entry) {
	if !n.Enabled(notify.PageScript) {
		return
	}
	if cl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		first, err := cl.Claim(ctx, "pagescripts:"+e.Key(), time.Now().Add(30*24*time.Hour))
		cancel()
		if err == nil && !first {
			return
		}
	}
	what := "ran a script from"
	if e.Kind == pagescripts.Connect {
		what = "sent a request to"
	}
	// What browsers reported, which anyone can send: made inert for the
	// chat it goes to, as every alert does with such text.
	lines := []string{
		"the pages of " + e.Host + " " + what + " " + notify.Untrusted(e.Origin, 300) + ", new to them",
		"reported by " + strconv.Itoa(len(e.Networks)) + " networks, " + strconv.FormatInt(e.Count, 10) + " times since " + e.First.UTC().Format(time.RFC3339),
	}
	if len(e.Pages) > 0 {
		pages := make([]string, len(e.Pages))
		for i, p := range e.Pages {
			pages[i] = notify.Path(p, 200)
		}
		lines = append(lines, "on "+strings.Join(pages, ", "))
	}
	if len(e.URLs) > 0 {
		urls := make([]string, len(e.URLs))
		for i, u := range e.URLs {
			urls[i] = notify.Untrusted(u, 300)
		}
		lines = append(lines, "loading "+strings.Join(urls, ", "))
	}
	lines = append(lines, "if it is the site's, mark it known on the dashboard (System, status: Page scripts)")
	n.Notify(notify.Event{Kind: notify.PageScript, Severity: notify.Warning,
		Title: "New " + e.Kind + " origin on " + e.Host, Lines: lines})
}

// syncPageScripts reads the other workers' inventory every minute, with a
// cluster, and forgets what no one reported for long every hour.
func syncPageScripts(ctx context.Context, s *pagescripts.Store, shared bool, log *slog.Logger) {
	failing := false
	minutes := 0
	for range tickUntil(ctx, time.Minute) {
		if minutes++; minutes%60 == 0 {
			s.Tidy(time.Now())
		}
		if !shared {
			continue
		}
		err := s.Sync()
		if err != nil && !failing {
			log.Warn("the other workers' page scripts not read", "err", err)
		}
		failing = err != nil
	}
}
