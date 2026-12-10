package edge

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/markdown"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// metrics are the labelled Prometheus series. Label values are bounded
// sets (actions, client categories, status classes), never client data.
type metrics struct {
	decisions      sync.Map                             // "action\x00category" -> *atomic.Uint64
	markdown       [len(markdownOutcomes)]atomic.Uint64 // by markdownOutcomes
	cache          [len(cacheOutcomes)]atomic.Uint64    // by cacheOutcomes
	cacheCollapsed atomic.Uint64
	statuses       [6]atomic.Uint64
	evalTime       histogram
}

func (m *metrics) decision(action, category string) {
	key := action + "\x00" + category
	c, ok := m.decisions.Load(key)
	if !ok {
		c, _ = m.decisions.LoadOrStore(key, new(atomic.Uint64))
	}
	c.(*atomic.Uint64).Add(1)
}

func (m *metrics) status(code int) {
	if i := code / 100; i >= 1 && i <= 5 {
		m.statuses[i].Add(1)
	}
}

// histogram is a fixed-bucket Prometheus histogram of durations.
type histogram struct {
	counts [len(evalBuckets) + 1]atomic.Uint64
	sumNs  atomic.Uint64
}

// evalBuckets (seconds) cover rule evaluation, typically 20µs-1ms.
var evalBuckets = [...]float64{0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.01, 0.1}

func (h *histogram) observe(d time.Duration) {
	s := d.Seconds()
	i := sort.SearchFloat64s(evalBuckets[:], s)
	h.counts[i].Add(1)
	h.sumNs.Add(uint64(d.Nanoseconds()))
}

// WriteMetrics renders all metrics in the Prometheus text format.
func (s *Server) WriteMetrics(w io.Writer) {
	c := &s.Counters
	counter := func(name, help string, v uint64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
	}
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
	}

	fmt.Fprintln(w, "# HELP tempeh_requests_total Requests by decision and client category.")
	fmt.Fprintln(w, "# TYPE tempeh_requests_total counter")
	var lines []string
	s.metrics.decisions.Range(func(k, v any) bool {
		action, category, _ := strings.Cut(k.(string), "\x00")
		lines = append(lines, fmt.Sprintf("tempeh_requests_total{action=%s,category=%s} %d", label(action), label(category), v.(*atomic.Uint64).Load()))
		return true
	})
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}

	counter("tempeh_shadow_blocks_total", "Requests that shadow-mode rules would have blocked.", c.ShadowBlocks.Load())
	counter("tempeh_ban_hits_total", "Requests rejected by a ban.", c.BannedHits.Load())
	counter("tempeh_challenges_solved_total", "Challenges answered correctly; the client got a clearance.", c.ChallengesSolved.Load())
	counter("tempeh_challenges_failed_total", "Challenge answers that were forged, wrong or for another client.", c.ChallengesFailed.Load())
	counter("tempeh_challenges_automated_total", "Challenge answers refused because the browser checks found automation.", c.ChallengesAutomated.Load())
	counter("tempeh_challenges_harder_total", "Challenge answers the browser checks asked for a harder proof of work.", c.ChallengesHarder.Load())
	counter("tempeh_labyrinth_pages_total", "Pages of the labyrinth served (action: labyrinth, and its links followed).", c.Labyrinth.Load())
	counter("tempeh_private_tokens_redeemed_total", "Privacy Pass tokens (Private Access Tokens) that cleared a client in place of a challenge.", c.TokensRedeemed.Load())
	counter("tempeh_private_tokens_refused_total", "Privacy Pass tokens that did not verify, or came twice.", c.TokensRefused.Load())
	counter("tempeh_untrusted_forwarded_total", "Requests with X-Forwarded-For/Forwarded from peers not in trusted_proxies.", c.UntrustedForwarded.Load())
	counter("tempeh_route_misses_total", "Requests no route of their host took, answered 404.", c.RouteMisses.Load())
	counter("tempeh_route_errors_total", "Route conditions (when) that failed to evaluate; the route did not take the request.", c.RouteErrors.Load())
	counter("tempeh_offender_bans_skipped_total", "Repeat offenders left unbanned because state.offender_bans.max_active or per_minute was reached (their reputation still blocks them).", c.OffenderBansSkipped.Load())
	counter("tempeh_onion_refused_total", "Connections to listen.onion closed for want of a PROXY header naming a Tor circuit.", c.OnionRefused.Load())
	counter("tempeh_concurrency_limited_total", "Requests rejected by the per-client concurrency cap.", c.Limited.Load())
	counter("tempeh_engine_errors_total", "Requests where rule evaluation reported an error.", c.EngineErrors.Load())
	counter("tempeh_upstream_errors_total", "Requests the upstream failed to answer.", c.UpstreamErrs.Load())
	counter("tempeh_events_dropped_total", "Events not written to disk because the queue was full.", s.Events.Dropped.Load())
	if s.NEL != nil {
		counter("tempeh_nel_reports_total", "Network error reports from browsers kept (nel), by this worker.", s.NEL.Accepted.Load())
		counter("tempeh_nel_reports_refused_total", "Network error reports dropped: malformed, about another site, too many from one client, or too large.", s.NEL.Refused.Load())
	}
	if s.PageScripts != nil {
		counter("tempeh_page_scripts_reports_total", "Reports of what a page loaded kept (page_scripts), by this worker.", s.PageScripts.Accepted.Load())
		counter("tempeh_page_scripts_reports_refused_total", "Reports of what a page loaded dropped: malformed, about another site, too many from one client, too large, or the inventory full.", s.PageScripts.Refused.Load())
		counter("tempeh_page_scripts_flagged_total", "Origins new to a site's pages this worker flagged, alerted on or not.", s.PageScripts.Flagged.Load())
		gauge("tempeh_page_scripts_new", "Origins flagged new to a site's pages and not yet marked known, as this worker has them.", float64(s.PageScripts.NewCount()))
	}

	if ps := slices.DeleteFunc(s.ProofStatus(), func(p ProofStatus) bool { return p.Header == "" }); len(ps) > 0 {
		fmt.Fprintln(w, "# HELP tempeh_proxy_proof_total Requests through a named proxy of proxy_proof, by what their proof said.")
		fmt.Fprintln(w, "# TYPE tempeh_proxy_proof_total counter")
		for _, p := range ps {
			for _, c := range []struct {
				result string
				n      uint64
			}{{ProofOK, p.OK}, {ProofMissing, p.Missing}, {ProofWrong, p.Wrong}} {
				fmt.Fprintf(w, "tempeh_proxy_proof_total{proxy=%q,result=%q} %d\n", p.Proxy, c.result, c.n)
			}
		}
	}

	counter("tempeh_tls_post_quantum_refused_total", "TLS handshakes to a host of tls.require_post_quantum refused for want of a post-quantum key exchange.", s.pq.refused.Load())
	if links := tlslink.Default.List(); len(links) > 0 {
		fmt.Fprintln(w, "# HELP tempeh_tls_link_post_quantum Whether the latest handshake of a TLS connection this worker opened itself was post-quantum (1) or classical (0), by kind and target.")
		fmt.Fprintln(w, "# TYPE tempeh_tls_link_post_quantum gauge")
		for _, l := range links {
			pq := 0
			if l.PQ {
				pq = 1
			}
			fmt.Fprintf(w, "tempeh_tls_link_post_quantum{kind=%s,target=%s} %d\n", label(l.Kind), label(l.Target), pq)
		}
	}

	fmt.Fprintln(w, "# HELP tempeh_responses_total Responses sent to clients by status class.")
	fmt.Fprintln(w, "# TYPE tempeh_responses_total counter")
	for i := 1; i <= 5; i++ {
		fmt.Fprintf(w, "tempeh_responses_total{class=\"%dxx\"} %d\n", i, s.metrics.statuses[i].Load())
	}

	fmt.Fprintln(w, "# HELP tempeh_markdown_total Answers to requests an agent asked Markdown for (markdown.hosts), by what was done with them.")
	fmt.Fprintln(w, "# TYPE tempeh_markdown_total counter")
	for i, o := range markdownOutcomes {
		fmt.Fprintf(w, "tempeh_markdown_total{outcome=%q} %d\n", o, s.metrics.markdown[i].Load())
	}

	fmt.Fprintln(w, "# HELP tempeh_cache_total Requests on the hosts the cache keeps (cache.hosts), by what it did for them.")
	fmt.Fprintln(w, "# TYPE tempeh_cache_total counter")
	for i, o := range cacheOutcomes {
		fmt.Fprintf(w, "tempeh_cache_total{outcome=%q} %d\n", o, s.metrics.cache[i].Load())
	}
	fmt.Fprintln(w, "# HELP tempeh_cache_collapsed_total Requests that waited for another of the same address on its way upstream, and got its answer.")
	fmt.Fprintln(w, "# TYPE tempeh_cache_collapsed_total counter")
	fmt.Fprintf(w, "tempeh_cache_collapsed_total %d\n", s.metrics.cacheCollapsed.Load())
	if s.cache != nil {
		st := s.cache.Stats()
		fmt.Fprintln(w, "# HELP tempeh_cache_bytes Memory the answers kept take (used), and the most they may (max, cache.max_mb).")
		fmt.Fprintln(w, "# TYPE tempeh_cache_bytes gauge")
		fmt.Fprintf(w, "tempeh_cache_bytes{of=\"used\"} %d\ntempeh_cache_bytes{of=\"max\"} %d\n", st.Bytes, st.Max)
		fmt.Fprintln(w, "# HELP tempeh_cache_entries Answers kept.")
		fmt.Fprintln(w, "# TYPE tempeh_cache_entries gauge")
		fmt.Fprintf(w, "tempeh_cache_entries %d\n", st.Entries)
	}

	h := &s.metrics.evalTime
	fmt.Fprintln(w, "# HELP tempeh_evaluation_seconds Time spent evaluating rules per request.")
	fmt.Fprintln(w, "# TYPE tempeh_evaluation_seconds histogram")
	var cum uint64
	for i, b := range evalBuckets {
		cum += h.counts[i].Load()
		fmt.Fprintf(w, "tempeh_evaluation_seconds_bucket{le=\"%g\"} %d\n", b, cum)
	}
	cum += h.counts[len(evalBuckets)].Load()
	fmt.Fprintf(w, "tempeh_evaluation_seconds_bucket{le=\"+Inf\"} %d\n", cum)
	fmt.Fprintf(w, "tempeh_evaluation_seconds_sum %g\n", float64(h.sumNs.Load())/1e9)
	fmt.Fprintf(w, "tempeh_evaluation_seconds_count %d\n", cum)

	if s.Certs != nil {
		fmt.Fprintln(w, "# HELP tempeh_tls_certificate_expiry_seconds When each certificate served expires (Unix time).")
		fmt.Fprintln(w, "# TYPE tempeh_tls_certificate_expiry_seconds gauge")
		for _, c := range s.Certs.Certs() {
			fmt.Fprintf(w, "tempeh_tls_certificate_expiry_seconds{name=%s,path=%s} %d\n", label(c.Name), label(c.Path), c.NotAfter.Unix())
		}
	}
	fmt.Fprintln(w, "# HELP tempeh_upstream_up Whether an upstream address answers (0 while it is left out after a failure).")
	fmt.Fprintln(w, "# TYPE tempeh_upstream_up gauge")
	targets := s.UpstreamTargets()
	// One series per address of each upstream: an address in two backends
	// is two series, told apart by backend and route.
	where := func(t UpstreamTarget) string {
		route := t.Host
		if t.Route != "" {
			route += " " + t.Route
		}
		return fmt.Sprintf("upstream=%s,route=%s,backend=%s", label(t.URL), label(route), label(t.Backend))
	}
	for _, t := range targets {
		up := 0
		if t.Up {
			up = 1
		}
		fmt.Fprintf(w, "tempeh_upstream_up{%s} %d\n", where(t), up)
	}
	fmt.Fprintln(w, "# HELP tempeh_upstream_in_flight Requests at an upstream address whose responses are not done, on this worker.")
	fmt.Fprintln(w, "# TYPE tempeh_upstream_in_flight gauge")
	for _, t := range targets {
		fmt.Fprintf(w, "tempeh_upstream_in_flight{%s} %d\n", where(t), t.InFlight)
	}
	fmt.Fprintln(w, "# HELP tempeh_upstream_connections_total Connections the requests to an upstream address took on this worker: opened for them, or kept open from one before (reused), since the upstream was set up.")
	fmt.Fprintln(w, "# TYPE tempeh_upstream_connections_total counter")
	for _, t := range targets {
		fmt.Fprintf(w, "tempeh_upstream_connections_total{%s,reused=\"false\"} %d\n", where(t), t.ConnsNew)
		fmt.Fprintf(w, "tempeh_upstream_connections_total{%s,reused=\"true\"} %d\n", where(t), t.ConnsReused)
	}
	fmt.Fprintln(w, "# HELP tempeh_upstream_held Whether an upstream address is drained or in maintenance (1), by state.")
	fmt.Fprintln(w, "# TYPE tempeh_upstream_held gauge")
	for _, t := range targets {
		if t.Held != nil {
			fmt.Fprintf(w, "tempeh_upstream_held{%s,state=%s} 1\n", where(t), label(t.Held.State))
		}
	}
	if s.Room != nil {
		if rooms := s.Room.Statuses(time.Now()); len(rooms) > 0 && s.roomsOn() { // off: no room is open, whatever this worker read last
			for _, m := range []struct {
				name, help string
				v          func(room.Status) float64
			}{
				{"tempeh_room_active", "Visitors inside a host's waiting room while it is open, as this worker last read it.", func(st room.Status) float64 { return float64(st.Active) }},
				{"tempeh_room_capacity", "The visitors a host's waiting room takes (waiting_room).", func(st room.Status) float64 { return float64(st.Capacity) }},
				{"tempeh_room_waiting", "Tickets in a host's waiting room not let in yet.", func(st room.Status) float64 { return float64(st.Waiting) }},
			} {
				fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", m.name, m.help, m.name)
				for _, st := range rooms {
					fmt.Fprintf(w, "%s{host=%s,room=%s} %g\n", m.name, label(st.Host), label(st.Room), m.v(st))
				}
			}
		}
		counter("tempeh_room_store_failed_total", "Times the waiting room's store did not answer, and requests went through.", s.Room.Failed.Load())
	}
	// How each host's upstream copes, as waiting_room.auto judges it: to
	// pick its thresholds by.
	if loads := s.Load.Measures(time.Now()); len(loads) > 0 {
		hosts := slices.Sorted(maps.Keys(loads))
		for _, m := range []struct {
			name, help string
			v          func(room.Measure) float64
		}{
			{"tempeh_host_upstream_in_flight", "Requests at a host's upstream now, on this worker (waiting_room.auto.in_flight).", func(x room.Measure) float64 { return float64(x.InFlight) }},
			{"tempeh_host_upstream_median_seconds", "The median time to the first byte of a host's upstream over the last 30s, as its histogram bin (waiting_room.auto.latency).", func(x room.Measure) float64 { return x.Median.Seconds() }},
			{"tempeh_host_upstream_failed_ratio", "The share of a host's upstream answers over the last 30s it failed: none, 502, 503, 504 (waiting_room.auto.errors).", func(x room.Measure) float64 {
				if x.Answers == 0 {
					return 0
				}
				return float64(x.Failed) / float64(x.Answers)
			}},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", m.name, m.help, m.name)
			for _, h := range hosts {
				fmt.Fprintf(w, "%s{host=%s} %g\n", m.name, label(h), m.v(loads[h]))
			}
		}
	}
	gauge("tempeh_tracked_clients", "Clients with behaviour counters in memory.", float64(s.Tracker.Len()))
	if s.Swarms != nil {
		gauge("tempeh_tracked_swarms", "Swarms (fingerprint and host) with counters in memory.", float64(s.Swarms.Len()))
	}
	gauge("tempeh_bans_active", "Active bans.", float64(len(s.Bans.List())))
	gauge("tempeh_tarpit_in_flight", "Requests currently held in the tarpit.", float64(len(s.tarpit)))
	if n := s.Notifier; n != nil {
		counter("tempeh_notifications_sent_total", "Messages delivered to Apprise.", n.Sent.Load())
		counter("tempeh_notifications_failed_total", "Messages Apprise did not accept.", n.Failed.Load())
		counter("tempeh_notifications_dropped_total", "Events dropped because the queue was full.", n.Dropped.Load())
	}
	if s.Blocklist != nil {
		gauge("tempeh_kernel_blocklist_entries", "Clients escalated to the kernel blocklist.", float64(s.Blocklist.Len()))
	}
	if c := s.cluster; c != nil {
		st := c.Stats()
		up := 0.0
		if st.Up {
			up = 1
		}
		gauge("tempeh_cluster_redis_up", "Whether the last exchange with Redis worked.", up)
		gauge("tempeh_cluster_events_queued", "Decisions waiting to go into the shared stream.", float64(st.EventsQueued))
		counter("tempeh_cluster_events_dropped_total", "Decisions that did not reach the shared stream.", st.EventsDropped)
	}

	rs := s.Engine.Rules()
	loaded := map[string]int{}
	for _, r := range rs.Rules {
		m := r.Meta()
		loaded[fmt.Sprintf("source=%s,mode=%s", label(m.Source), label(string(m.Mode)))]++
	}
	fmt.Fprintln(w, "# HELP tempeh_rules_loaded Loaded rules by source and mode.")
	fmt.Fprintln(w, "# TYPE tempeh_rules_loaded gauge")
	keys := make([]string, 0, len(loaded))
	for k := range loaded {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "tempeh_rules_loaded{%s} %d\n", k, loaded[k])
	}

	// Rule hits reset when rules are reloaded; Prometheus' rate() treats
	// that like a counter reset.
	fmt.Fprintln(w, "# HELP tempeh_rule_hits_total Matches per rule since the rules were loaded.")
	fmt.Fprintln(w, "# TYPE tempeh_rule_hits_total counter")
	for _, st := range rs.Stats() {
		if st.Hits > 0 {
			fmt.Fprintf(w, "tempeh_rule_hits_total{rule=%s,title=%s,source=%s,mode=%s} %d\n",
				label(st.ID), label(truncateLabel(st.Title)), label(st.Source), label(string(st.Mode)), st.Hits)
		}
	}
	if n := s.cfg.Stats.PrometheusTop; n > 0 && s.Stats != nil {
		win := s.cfg.Stats.PrometheusTopWindow
		rep := s.Stats.Query(win, win, n)
		fmt.Fprintf(w, "# HELP tempeh_top_requests Top-%d keys per dimension over the last %s (approximate).\n", n, win)
		fmt.Fprintln(w, "# TYPE tempeh_top_requests gauge")
		dims := make([]string, 0, len(rep.Top))
		for d := range rep.Top {
			dims = append(dims, d)
		}
		sort.Strings(dims)
		for _, d := range dims {
			for _, kv := range rep.Top[d] {
				fmt.Fprintf(w, "tempeh_top_requests{dimension=%s,key=%s} %d\n", label(d), label(truncateLabel(kv.Key)), kv.Count)
			}
		}
	}
	gauge("tempeh_score_threshold_block", "Score at which requests are blocked.", float64(rs.Thresholds.Block))
	gauge("tempeh_score_threshold_tarpit", "Score at which requests are tarpitted.", float64(rs.Thresholds.Tarpit))
	gauge("tempeh_score_threshold_challenge", "Score at which requests are challenged (0: never by score).", float64(rs.Thresholds.Challenge))
}

// label quotes a Prometheus label value. Only \\, \" and \n are escapes in
// the text format (so Go's %q is not suitable), and values must be valid
// UTF-8: request paths decode to arbitrary bytes, and a single invalid
// value makes Prometheus reject the entire scrape. Every label goes through
// here.
func label(v string) string {
	return `"` + labelEscaper.Replace(strings.ToValidUTF8(v, "\uFFFD")) + `"`
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "")

func truncateLabel(s string) string {
	if r := []rune(s); len(r) > 100 {
		return string(r[:100])
	}
	return s
}

// markdownOutcomes are what can be done with an answer an agent asked
// Markdown for, as tempeh_markdown_total labels them.
var markdownOutcomes = [...]string{markdown.Converted, markdown.Native, markdown.NotHTML, markdown.TooLarge, markdown.Unread, markdown.Busy}

func (m *metrics) markdownOutcome(outcome string) {
	for i, o := range markdownOutcomes {
		if o == outcome {
			m.markdown[i].Add(1)
			return
		}
	}
}
