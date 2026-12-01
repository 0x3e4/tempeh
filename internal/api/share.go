package api

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/explain"
	"github.com/0x3e4/tempeh/internal/search"
	"github.com/0x3e4/tempeh/internal/share"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// ShareRequest is the body of POST /v1/events/{id}/share; every field may
// be left out.
type ShareRequest struct {
	TTL    string `json:"ttl"`    // how long the link works: default 24h, at most share.max_ttl
	Views  *int   `json:"views"`  // how often it can be opened: default 1; 0 any number until it expires
	Detail string `json:"detail"` // summary (default) or technical
	Note   string `json:"note"`   // shown at the top of the report
}

// ShareManyRequest is the body of POST /v1/shares: a link to the report of
// several decisions, picked as GET /v1/events picks them.
type ShareManyRequest struct {
	ShareRequest
	// Filter: ip, asn, country, host, path, rule, q (as GET /v1/events
	// takes them; at least one of these) and action.
	Filter map[string]string `json:"filter"`
	Limit  int               `json:"limit"` // the newest this many: default and at most share.MaxMany (10000)
}

// ShareLink answers it. The URL is only ever in this answer: tempeh keeps
// the hash of its token.
type ShareLink struct {
	URL string `json:"url"`
	state.ShareInfo
	// Lines is how many lines a report about several has: the same
	// requests share one.
	Lines int `json:"lines,omitempty"`
}

const (
	defaultShareTTL = 24 * time.Hour
	maxShareViews   = 100
)

// shareOptions are a link's settings, checked.
type shareOptions struct {
	ttl    time.Duration
	views  int
	detail string
	note   string
}

func (a *API) shareOptions(req ShareRequest) (shareOptions, error) {
	o := shareOptions{ttl: defaultShareTTL, views: 1, detail: req.Detail, note: cleanNote(req.Note)}
	max := a.Config().Share.MaxTTL
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 {
			return o, errors.New("ttl must be a duration such as 1h or 24h")
		}
		o.ttl = d
	}
	if o.ttl > max {
		return o, errors.New("ttl may be at most " + max.String() + " (share.max_ttl)")
	}
	if req.Views != nil {
		o.views = *req.Views
	}
	if o.views < 0 || o.views > maxShareViews {
		return o, errors.New("views must be from 0 (any number until it expires) to 100")
	}
	switch o.detail {
	case "":
		o.detail = share.Summary
	case share.Summary, share.Technical:
	default:
		return o, errors.New("detail must be summary or technical")
	}
	if utf8.RuneCountInString(o.note) > share.MaxNote {
		return o, errors.New("the note may have at most 2000 characters")
	}
	return o, nil
}

// linkHost is the site a link to ev goes to: the one the request went to.
// A name tempeh does not serve is whoever registered it: a link there would
// hand them the token.
func (a *API) linkHost(ev *events.Event) (string, bool) {
	host, ok := shareHost(ev.Request.Host)
	return host, ok && ev.Decision.Reason != edge.ReasonMisdirected && a.Edge.Serves(stats.Host(host))
}

// addShare keeps a link and answers with it.
func (a *API) addShare(w http.ResponseWriter, r *http.Request, o shareOptions, host string, e state.ShareEntry) {
	token, hash := share.Token()
	now := time.Now()
	e.Host, e.Detail, e.Views, e.By, e.Created, e.Expires = host, o.detail, o.views, a.actor(r), now, now.Add(o.ttl)
	note(r, "event", e.Event, "decisions", e.Count, "scope", e.Scope, "share", hash[:state.ShareIDLen],
		"detail", o.detail, "views", o.views, "ttl", o.ttl.String())
	if err := a.Edge.Shares.Add(hash, e); err != nil {
		failed(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ShareLink{
		URL: "https://" + host + edge.SharePath + token,
		ShareInfo: state.ShareInfo{ID: hash[:state.ShareIDLen], Event: e.Event, Count: e.Count, Scope: e.Scope, Host: host,
			Detail: e.Detail, Views: e.Views, By: e.By, Created: e.Created, Expires: e.Expires},
		Lines: len(e.Report.Items) + e.Report.More,
	})
}

// createShare makes a link to the report of one decision, for someone
// without the dashboard. The report is made now and kept as it is: the
// link shows no more than was shared, and works after the decision has
// left the event log.
func (a *API) createShare(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Shares == nil {
		writeErr(w, http.StatusNotFound, "share.enabled is off")
		return
	}
	ev, ok := a.Edge.Events.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "event not in memory (it may be older than the ring buffer)")
		return
	}
	var req ShareRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	o, err := a.shareOptions(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	host, ok := a.linkHost(&ev)
	if !ok {
		writeErr(w, http.StatusBadRequest, "the request went to no site served here, so there is no site for the link")
		return
	}
	a.addShare(w, r, o, host, state.ShareEntry{Event: ev.Request.ID, Report: share.Build(&ev, o.detail, o.note)})
}

// shareFilters are what may pick the decisions of a link to several; one
// of them at least, so a link never shares everything. shareNarrows only
// narrow what those picked: every 4xx or every browser would be anyone's.
var (
	shareFilters = []string{"ip", "asn", "country", "host", "path", "rule", "q", "mcp", "bot", "api", "op", "backend"}
	shareNarrows = []string{"action", "category", "status", "verified", "time", "tz"}
)

// createShares makes a link to the report of several decisions: a client's,
// a network's, those to a path, the newest first.
func (a *API) createShares(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Shares == nil {
		writeErr(w, http.StatusNotFound, "share.enabled is off")
		return
	}
	var req ShareManyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	o, err := a.shareOptions(req.ShareRequest)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	q := url.Values{}
	for k, v := range req.Filter {
		if !slices.Contains(shareFilters, k) && !slices.Contains(shareNarrows, k) {
			writeErr(w, http.StatusBadRequest, "filter: "+k+" is not one of "+strings.Join(append(append([]string{}, shareFilters...), shareNarrows...), ", "))
			return
		}
		if v = strings.TrimSpace(v); v != "" && !(k == "action" && v == "all") {
			q.Set(k, v)
		}
	}
	// A query that only leaves decisions out (NOT bot:Googlebot) picks
	// none; one that does not parse fails below.
	picks := func(k string) bool {
		if k != "q" || !q.Has(k) {
			return q.Has(k)
		}
		p, err := search.Parse(q.Get(k))
		return err != nil || p.Picks()
	}
	if !slices.ContainsFunc(shareFilters, picks) {
		writeErr(w, http.StatusBadRequest, "filter: pick the decisions by "+strings.Join(shareFilters, ", "))
		return
	}
	filter, err := a.eventFilter(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	limit := req.Limit
	if limit <= 0 || limit > share.MaxMany {
		limit = share.MaxMany
	}
	// The decisions are gathered as the log is read, not copied out of it:
	// the report keeps a line per kind of request.
	many := share.NewMany(o.detail)
	// The sites the link could be on, newest first: checked once the log is
	// let go, as the check reads the hosts served.
	var sites []events.Event
	seen := map[string]bool{}
	a.Edge.Events.Each(func(e *events.Event) {
		if many.Count() >= limit || filter != nil && !filter(e) {
			return
		}
		many.Add(e)
		if k := e.Request.Host + " | " + e.Decision.Reason; !seen[k] && len(sites) < 64 {
			seen[k] = true
			var s events.Event
			s.Request.Host, s.Decision.Reason = e.Request.Host, e.Decision.Reason
			sites = append(sites, s)
		}
	})
	host, ok := "", false
	for i := range sites {
		if host, ok = a.linkHost(&sites[i]); ok {
			break
		}
	}
	if many.Count() == 0 {
		writeErr(w, http.StatusNotFound, "no decision in memory matches")
		return
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "none of the requests went to a site served here, so there is no site for the link")
		return
	}
	scope := shareScope(a.scopeValues(q), o.detail)
	a.addShare(w, r, o, host, state.ShareEntry{Count: many.Count(), Scope: scope, Report: many.Report(o.note, scope)})
}

// scopeValues are the filter values as a link's scope may name them: with
// pseudonyms, an address the operator typed is its pseudonym, as the events
// name the client. The scope is kept with the link, listed to readers,
// shown to whoever holds the link and written to the audit log.
func (a *API) scopeValues(q url.Values) url.Values {
	c, err := a.asHeld(q)
	if err != nil {
		return q // the filter took these values already: it does not happen
	}
	return c
}

// maskPattern cuts a pattern of addresses to what a masked address shows:
// three groups of an IPv4 address (203.0.113.7* is 203.0.113.*), three of
// an IPv6 one (a /48).
func maskPattern(p string) string {
	lit := p[:strings.IndexAny(p+"*", "*?")]
	sep := "."
	if strings.Contains(lit, ":") {
		sep = ":"
	}
	groups := strings.Split(lit, sep)
	groups = groups[:len(groups)-1] // the last is cut by the pattern, or empty
	if len(groups) > 3 {
		groups = groups[:3]
	}
	if len(groups) == 0 {
		return "*"
	}
	return strings.Join(groups, sep) + sep + "*"
}

// timeScope is the time a link's filter takes, from time= and what q=
// requires of timestamp:, as the moments it reaches in UTC: a window that
// moves with the clock (>=now-1h) is fixed when the link is made, as the
// decisions it holds are.
func timeScope(q url.Values, now time.Time) string {
	loc, err := zone(q.Get("tz"))
	if err != nil {
		loc = time.UTC
	}
	var from, until time.Time
	if v := q.Get("time"); v != "" {
		if p, err := search.ParseTime(v, now, loc); err == nil {
			from, until = p.Window()
		}
	}
	if p, err := search.ParseIn(q.Get("q"), now, loc); err == nil {
		f, u := p.Window()
		from, until = search.Intersect(from, until, f, u)
	}
	const layout = "2006-01-02 15:04:05 UTC"
	switch {
	case !from.IsZero() && !until.IsZero():
		return "from " + from.UTC().Format(layout) + " to before " + until.UTC().Format(layout)
	case !from.IsZero():
		return "from " + from.UTC().Format(layout)
	case !until.IsZero():
		return "before " + until.UTC().Format(layout)
	}
	return ""
}

// shareScope says how a link's decisions were picked, as the report shows
// it: with the client's address masked in the summary.
func shareScope(q url.Values, detail string) string {
	var parts []string
	add := func(k, label string, show func(string) string) {
		if v := q.Get(k); v != "" {
			parts = append(parts, label+" "+show(v))
		}
	}
	addr := func(v string) string {
		if detail == share.Technical {
			return v
		}
		if _, err := netip.ParseAddr(v); err == nil {
			return share.Mask(v)
		}
		if p, err := netip.ParsePrefix(v); err == nil {
			// A network names its clients as much as their address: no more
			// of it than a masked address shows.
			a := p.Addr().Unmap()
			if a.Is4() && p.Bits() > 24 || !a.Is4() && p.Bits() > 48 {
				return share.Mask(a.String())
			}
			return p.Masked().String()
		}
		return v
	}
	same := func(v string) string { return v }
	add("ip", "from", addr)
	add("asn", "from network", func(v string) string { return "AS" + strings.TrimPrefix(strings.ToUpper(v), "AS") })
	add("country", "from", strings.ToUpper)
	add("host", "to", same)
	add("path", "for", same)
	add("rule", "matched by", same)
	// The query with its addresses masked as ip= is, and its patterns of
	// addresses cut to what a masked address shows.
	add("q", "matching", func(v string) string {
		p, err := search.Parse(v)
		if err != nil || detail == share.Technical {
			return "\"" + v + "\""
		}
		// In any field: headers.x-forwarded-for:203.0.113.7 names a
		// client as client_ip does.
		return "\"" + p.Rewrite(func(t search.Term) (string, bool) {
			switch {
			case (t.Field == "client_ip" || addressLike(t)) && t.Pattern:
				return maskPattern(t.Value), true
			case t.Field == "client_ip" || t.Address() || isPrefix(t.Value):
				return addr(t.Value), true
			case hidesAddress(t):
				// 203.0.113.7:443, [::1], "from 203.0.113.7": each address
				// in it as a masked one shows.
				return maskAddresses(t.Value, func(v string) string {
					if _, err := netip.ParseAddr(v); err == nil {
						return share.Mask(v)
					}
					return "…"
				}), true
			}
			return "", false
		}) + "\""
	})
	add("mcp", "MCP", same)
	add("bot", "claiming to be", same)
	add("api", "to the API", same)
	add("backend", "taken by the route", same)
	if op := q.Get("op"); op == "unknown" {
		parts = append(parts, "for endpoints the API's document lacks")
	} else {
		add("op", "for", same)
	}
	switch q.Get("verified") {
	case "yes":
		parts = append(parts, "verified")
	case "no":
		parts = append(parts, "not verified")
	case "unverifiable":
		parts = append(parts, "unverifiable")
	}
	add("category", "category", same)
	add("status", "status", same)
	if s := timeScope(q, time.Now()); s != "" {
		parts = append(parts, s)
	}
	switch q.Get("action") {
	case "block":
		parts = append(parts, "refused")
	case "challenge":
		parts = append(parts, "checked")
	case "tarpit":
		parts = append(parts, "slowed down")
	case "labyrinth":
		parts = append(parts, "sent into the labyrinth")
	case "allow":
		parts = append(parts, "let through")
	}
	return explain.Clean(strings.Join(parts, ", "))
}

// shareHost is the site of a link: the request's Host as a checked host
// name or address, with its port unless that is 443.
func shareHost(raw string) (string, bool) {
	h := stats.Host(raw)
	if h == "" {
		return "", false
	}
	if ip, err := netip.ParseAddr(h); err == nil && ip.Is6() {
		h = "[" + h + "]"
	}
	if _, port, err := net.SplitHostPort(raw); err == nil {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		if n != 443 {
			h += ":" + port
		}
	}
	return h, true
}

// cleanNote keeps a note's text and line breaks, nothing a terminal or a
// page would interpret.
func cleanNote(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), "")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= 0x20 && r != 0x7f && (r < 0x80 || r > 0x9f) {
			return r
		}
		return -1
	}, s))
}

func (a *API) listShares(w http.ResponseWriter, _ *http.Request) {
	if a.Edge.Shares == nil {
		writeJSON(w, http.StatusOK, []state.ShareInfo{})
		return
	}
	writeJSON(w, http.StatusOK, a.Edge.Shares.List())
}

// removeShare withdraws a link: it stops working at once, on every worker.
func (a *API) removeShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "share", id)
	if a.Edge.Shares == nil {
		writeErr(w, http.StatusNotFound, "share.enabled is off")
		return
	}
	found, err := a.Edge.Shares.Remove(id)
	switch {
	case err != nil:
		failed(w, err)
	case !found:
		writeErr(w, http.StatusNotFound, "no shared link "+id)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// isPrefix says whether v is an address prefix (addr masks one).
func isPrefix(v string) bool {
	_, err := netip.ParsePrefix(v)
	return err == nil
}
