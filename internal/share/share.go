// Package share makes the report of a decision that a shared link shows
// to someone without the dashboard, and the links' tokens. A report holds
// only what it needs to make sense: the summary detail leaves out the
// client's full address, its headers, query values, the score and the
// thresholds, the rules' expressions and everything about other clients;
// the technical detail adds what someone debugging their client needs.
package share

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/explain"
	"github.com/0x3e4/tempeh/internal/page"
)

// Details of a report.
const (
	Summary   = "summary"
	Technical = "technical"
)

// MaxNote bounds the note whoever shares a decision adds to it.
const MaxNote = 2000

// Token returns a new link token and the hash it is kept under: only the
// hash is stored, so the store does not hold working links.
func Token() (token, hash string) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, Hash(token)
}

// Hash is what a token is stored under.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidToken reports whether s has the shape of a token, so a guess costs
// no lookup.
func ValidToken(s string) bool {
	if len(s) != 22 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}

// Build makes the report of e with the given detail and note.
func Build(e *events.Event, detail, note string) page.Report {
	r, d := &e.Request, &e.Decision
	rep := page.Report{
		Detail:    detail,
		Reference: r.ID,
		Time:      r.Time,
		Host:      text(r.Host, 253),
		Request:   requestText(r, detail),
		Status:    r.Status,
		Action:    string(d.Action),
		Note:      strings.TrimSpace(note),
	}
	c := &r.Client
	rep.Client = clientFacts(r, detail)
	rep.Rules = rules(e, detail)

	if detail == Technical {
		t := []page.Fact{
			{Label: "Decision", Value: fmt.Sprintf("%s, score %d", d.Action, d.Score)},
		}
		if d.Reason != "" {
			t = append(t, page.Fact{Label: "Reason", Value: text(d.Reason, 300)})
		}
		if ua := r.Headers["user-agent"]; ua != "" {
			t = append(t, page.Fact{Label: "User-Agent", Value: text(ua, 400)})
		}
		if r.TLS.Present {
			t = append(t, page.Fact{Label: "TLS", Value: fmt.Sprintf("JA4 %s, ALPN %s", text(r.TLS.JA4, 40), cmp.Or(text(r.TLS.ALPN, 20), "none"))})
		}
		if r.Proto != "" {
			t = append(t, page.Fact{Label: "Protocol", Value: text(r.Proto, 16)})
		}
		t = append(t, page.Fact{Label: "Bot score", Value: fmt.Sprintf("%d of 100 (how likely the request is automated)", c.BotScore)})
		if s := signals(c); s != "" {
			t = append(t, page.Fact{Label: "Signals", Value: s})
		}
		t = append(t, page.Fact{Label: "Last minute", Value: fmt.Sprintf("%d requests, %d not found, %d errors, %d distinct paths",
			c.Rate1m, c.NotFound1m, c.Errors1m, c.DistinctPaths1m)})
		rep.Technical = t
	}
	rep.Advice = advice(e)
	return rep
}

// requestText is a request's method and path, its query as the detail
// shows it: parameter names (technical) or only that there is one.
func requestText(r *engine.Request, detail string) string {
	s := text(r.Method, 16) + " " + text(r.Path, 300)
	if r.Query != "" {
		if detail == Technical {
			s += "?" + queryNames(r.Query)
		} else {
			s += "?…"
		}
	}
	return s
}

// address is the client's address as the detail shows it.
func address(ip, detail string) string {
	if detail == Technical {
		return ip
	}
	return Mask(ip)
}

// clientFacts is what tempeh saw of a request's client.
func clientFacts(r *engine.Request, detail string) []page.Fact {
	c := &r.Client
	out := []page.Fact{{Label: "Address", Value: address(r.ClientIP, detail)}}
	if c.Country != "" {
		out = append(out, page.Fact{Label: "Country", Value: c.Country})
	}
	if c.ASOrg != "" {
		out = append(out, page.Fact{Label: "Network", Value: text(c.ASOrg, 120)})
	}
	out = append(out, page.Fact{Label: "Client", Value: Category(c.Category)})
	if c.Bot != "" {
		v := text(c.Bot, 80)
		switch {
		case c.BotVerified:
			v += ", verified"
		case c.Verifiable:
			v += ", claimed but not verified"
		}
		out = append(out, page.Fact{Label: "Bot", Value: v})
	}
	return out
}

// rules are the enforced rules that applied to e, in plain words; shadow
// rules did nothing to it.
func rules(e *events.Event, detail string) []page.Fact {
	var out []page.Fact
	for _, m := range append(append([]engine.Match{}, e.Decision.Matches...), e.ResponseMatches...) {
		if m.Mode != engine.ModeEnforce || m.Overruled {
			continue
		}
		out = append(out, page.Fact{Label: effect(m, detail), Value: ruleTitle(m)})
	}
	if e.Ban != "" {
		out = append(out, page.Fact{Label: "refused it", Value: "a ban on the client's address, network or fingerprint"})
	}
	return out
}

func ruleTitle(m engine.Match) string {
	switch {
	case m.Title != "":
		return text(m.Title, 200)
	case m.Rule == "reputation":
		return "refused requests from the same client shortly before"
	}
	return text(m.Rule, 200)
}

// Mask hides the host part of an address: the /24 of an IPv4 address, the
// /48 of an IPv6 one.
func Mask(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown"
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.x", b[0], b[1], b[2])
	}
	p, _ := a.Prefix(48)
	return p.String()
}

// Category says what a client category means.
func Category(c string) string {
	switch c {
	case "browser":
		return "a web browser"
	case "search_engine":
		return "a search engine's crawler"
	case "ai_crawler":
		return "an AI crawler (collects pages for training)"
	case "ai_assistant":
		return "an AI assistant fetching a page for someone"
	case "ai_agent":
		return "an AI agent"
	case "seo":
		return "an SEO crawler"
	case "monitoring":
		return "a monitoring service"
	case "scanner":
		return "a security scanner"
	case "tool":
		return "a script, HTTP library or command-line tool"
	}
	return "unknown"
}

func effect(m engine.Match, detail string) string {
	switch m.Action {
	case engine.ActionBlock:
		return "refused it"
	case engine.ActionChallenge:
		return "asked for a check"
	case engine.ActionTarpit:
		return "slowed it down"
	case engine.ActionLabyrinth:
		return "answered it with generated pages instead of the site"
	case engine.ActionAllow:
		return "let it through"
	case engine.ActionScore:
		if detail == Technical {
			return fmt.Sprintf("added %d", m.Score)
		}
		return "counted against it"
	}
	return string(m.Action)
}

func signals(c *engine.ClientInfo) string {
	var s []string
	if len(c.BrowserGaps) > 0 {
		s = append(s, "lacks what its browser sends: "+strings.Join(c.BrowserGaps, ", "))
	}
	if c.UATLSMismatch {
		s = append(s, "the user-agent names a browser the TLS handshake does not match")
	}
	if c.UAOSMismatch {
		s = append(s, "the user-agent names another OS than the TCP stack")
	}
	if c.UAH2Mismatch {
		s = append(s, "the user-agent names a browser whose HTTP/2 stack works otherwise")
	}
	if c.EarlyRetries1m > 0 {
		s = append(s, fmt.Sprintf("%d requests before Retry-After had passed", c.EarlyRetries1m))
	}
	return text(strings.Join(s, "; "), 400)
}

// advice is what the person who made the request can do about it, from
// what the decision rests on.
func advice(e *events.Event) []string {
	r, d := &e.Request, &e.Decision
	if d.Action == engine.ActionAllow {
		return nil
	}
	var out []string
	has := func(rule string) bool {
		for _, m := range d.Matches {
			if m.Rule == rule && m.Mode == engine.ModeEnforce && !m.Overruled {
				return true
			}
		}
		return false
	}
	switch {
	case e.Ban != "":
		out = append(out, "The client's address, network or fingerprint is banned on this site. Only its operators can lift that.")
	case r.Client.Category == "tool" || has("scripted-client"):
		out = append(out, "Requests from scripts and command-line tools are refused here. Open the page in a web browser, or ask the operators to let your tool in.")
	}
	if r.Client.UATLSMismatch || len(r.Client.BrowserGaps) > 0 {
		out = append(out, "The browser did not send what a browser of its kind sends. Extensions or privacy tools that change the user-agent do that: try without them, or in another browser.")
	}
	if has("reputation") {
		out = append(out, "Many refused requests came from the same address shortly before. Wait about ten minutes before trying again.")
	}
	if strings.Contains(d.Reason, "concurrent requests") {
		out = append(out, "Too many requests came from the same address at once, as a shared network (an office, a mobile carrier) can cause. Try again in a moment.")
	}
	if d.Action == engine.ActionChallenge {
		out = append(out, "The check needs JavaScript and cookies for this site.")
	}
	return append(out, closing)
}

// queryNames is a query string with its values left out.
func queryNames(q string) string {
	var names []string
	for _, kv := range strings.Split(q, "&") {
		k, _, _ := strings.Cut(kv, "=")
		if k != "" {
			names = append(names, k+"=…")
		}
	}
	return text(strings.Join(names, "&"), 300)
}

// text cleans what a client sent and cuts it to n runes.
func text(s string, n int) string {
	s = explain.Clean(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// closing is the advice every report ends with.
const closing = "If this was a mistake, reply to whoever sent you this link and quote the reference."

// MaxMany bounds the decisions one report counts: the newest this many the
// filter picks. MaxItems bounds the lines it keeps: the same requests
// share a line, and the most frequent kinds are listed.
const (
	MaxMany  = 10000
	MaxItems = 200
)

// maxGroupClients bounds the addresses a report counts.
const maxGroupClients = 1000

// Many gathers the decisions of a report about several, newest first,
// without keeping them: what they have in common, how often each rule
// applied, and one line per kind of request (site, method and path,
// status, what tempeh did and why). Add them, then make the Report.
type Many struct {
	detail     string
	n          int
	newest     *events.Event // a copy of the first added
	oldest     time.Time
	hosts, ips map[string]bool
	actions    map[string]int
	// What every decision shares, while it does.
	country, network, category             string
	sameCountry, sameNetwork, sameCategory bool

	groups  map[string]*group
	order   []*group
	tallies map[string]*tally
	tallyBy []string
	advised map[string]bool
	advices []string
}

type group struct {
	item      page.Item
	ip        string          // the newest address
	clients   map[string]bool // up to maxGroupClients
	minScore  int
	maxScore  int
	hostShown string
}

type tally struct {
	label, value string
	n            int
}

// NewMany starts a report about several decisions with the detail given.
func NewMany(detail string) *Many {
	return &Many{detail: detail, hosts: map[string]bool{}, ips: map[string]bool{}, actions: map[string]int{},
		groups: map[string]*group{}, tallies: map[string]*tally{}, advised: map[string]bool{},
		sameCountry: true, sameNetwork: true, sameCategory: true}
}

// Count is how many decisions were added.
func (m *Many) Count() int { return m.n }

// Add takes the next decision, older than those before it. It copies what
// it keeps: e may change after it returns.
func (m *Many) Add(e *events.Event) {
	r, d := &e.Request, &e.Decision
	if m.n == 0 {
		c := *e
		m.newest = &c
		m.country, m.network, m.category = r.Client.Country, r.Client.ASOrg, r.Client.Category
	}
	m.n++
	m.oldest = r.Time
	m.hosts[engine.NormalizeHost(r.Host)] = true // shop.example.com and shop.example.com:443 are one site
	if len(m.ips) <= maxGroupClients {
		m.ips[r.ClientIP] = true
	}
	m.actions[string(d.Action)]++
	m.sameCountry = m.sameCountry && r.Client.Country == m.country
	m.sameNetwork = m.sameNetwork && r.Client.ASOrg == m.network
	m.sameCategory = m.sameCategory && r.Client.Category == m.category

	var why []string
	for _, f := range rules(e, Summary) {
		why = append(why, f.Value)
		key := f.Label + "\x00" + f.Value
		t := m.tallies[key]
		if t == nil {
			t = &tally{label: f.Label, value: f.Value}
			m.tallies[key] = t
			m.tallyBy = append(m.tallyBy, key)
		}
		t.n++
	}
	reason := text(strings.Join(why, "; "), 400)
	req := requestText(r, m.detail)
	key := strings.Join([]string{engine.NormalizeHost(r.Host), req, strconv.Itoa(r.Status), string(d.Action), reason}, "\x00")
	g := m.groups[key]
	if g == nil {
		g = &group{item: page.Item{Time: r.Time, Request: req, Status: r.Status, Action: string(d.Action),
			Why: reason, Reference: r.ID}, ip: r.ClientIP, clients: map[string]bool{},
			minScore: d.Score, maxScore: d.Score, hostShown: text(r.Host, 253)}
		m.groups[key] = g
		m.order = append(m.order, g)
	}
	g.item.Count++
	g.item.First = r.Time
	g.minScore, g.maxScore = min(g.minScore, d.Score), max(g.maxScore, d.Score)
	if len(g.clients) < maxGroupClients {
		g.clients[r.ClientIP] = true
	}
	for _, a := range advice(e) {
		if !m.advised[a] {
			m.advised[a] = true
			m.advices = append(m.advices, a)
		}
	}
}

// Report makes the report of what was added; scope says how the decisions
// were picked: a client's, a network's, a path's.
func (m *Many) Report(note, scope string) page.Report {
	rep := page.Report{Detail: m.detail, Note: strings.TrimSpace(note), Scope: text(scope, 300)}
	if m.n == 0 {
		return rep
	}
	newest := m.newest
	rep.Time, rep.Until = m.oldest, newest.Request.Time
	rep.Total, rep.Actions = m.n, m.actions
	rep.Host = text(newest.Request.Host, 253)
	if len(m.hosts) > 1 {
		rep.Host = fmt.Sprintf("%d sites", len(m.hosts))
	}
	if len(m.actions) == 1 {
		rep.Action = string(newest.Decision.Action)
	}

	// The client: all of it when it is one, else what they share.
	if len(m.ips) == 1 {
		rep.Client = clientFacts(&newest.Request, m.detail)
	} else {
		many := fmt.Sprintf("%d different", len(m.ips))
		if len(m.ips) > maxGroupClients {
			many = fmt.Sprintf("more than %d different", maxGroupClients)
		}
		rep.Client = []page.Fact{{Label: "Addresses", Value: many}}
		if m.sameCountry && m.country != "" {
			rep.Client = append(rep.Client, page.Fact{Label: "Country", Value: m.country})
		}
		if m.sameNetwork && m.network != "" {
			rep.Client = append(rep.Client, page.Fact{Label: "Network", Value: text(m.network, 120)})
		}
		if m.sameCategory && m.category != "" {
			rep.Client = append(rep.Client, page.Fact{Label: "Client", Value: Category(m.category)})
		}
	}

	// The lines: the most frequent first, and among equals the newest (the
	// order they came in: the sort is stable). While every request came
	// once, that is newest first.
	lines := slices.Clone(m.order)
	slices.SortStableFunc(lines, func(a, b *group) int { return cmp.Compare(b.item.Count, a.item.Count) })
	if len(lines) > MaxItems {
		rep.More = len(lines) - MaxItems
		for _, g := range lines[MaxItems:] {
			rep.MoreRequests += g.item.Count
		}
		lines = lines[:MaxItems]
	}
	for _, g := range lines {
		it := g.item
		if it.Count == 1 {
			it.Count, it.First = 0, time.Time{}
		}
		if len(m.hosts) > 1 {
			it.Host = g.hostShown
		}
		if len(m.ips) > 1 {
			who := address(g.ip, m.detail)
			switch n := len(g.clients); {
			case n >= maxGroupClients:
				who = fmt.Sprintf("%d+ addresses", maxGroupClients)
			case n > 1:
				who = fmt.Sprintf("%d addresses", n)
			}
			it.Request = who + "  " + it.Request
		}
		if m.detail == Technical {
			score := fmt.Sprintf("score %d", g.minScore)
			if g.maxScore != g.minScore {
				score = fmt.Sprintf("score %d to %d", g.minScore, g.maxScore)
			}
			it.Why = text(strings.TrimSuffix(score+"; "+it.Why, "; "), 400)
		}
		rep.Items = append(rep.Items, it)
	}

	// The rules, by how often each applied; the advice of all, once each.
	for _, key := range m.tallyBy {
		t := m.tallies[key]
		v := t.value
		if t.n > 1 {
			v = fmt.Sprintf("%s (%d times)", v, t.n)
		}
		rep.Rules = append(rep.Rules, page.Fact{Label: t.label, Value: v})
	}
	advices := slices.Clone(m.advices)
	// The closing advice goes last.
	for i, a := range advices {
		if a == closing {
			advices = append(append(advices[:i:i], advices[i+1:]...), a)
			break
		}
	}
	rep.Advice = advices

	if m.detail == Technical {
		r := &newest.Request
		if ua := r.Headers["user-agent"]; ua != "" && len(m.ips) == 1 {
			rep.Technical = append(rep.Technical, page.Fact{Label: "User-Agent", Value: text(ua, 400) + " (the newest)"})
		}
		if r.TLS.Present && len(m.ips) == 1 {
			rep.Technical = append(rep.Technical, page.Fact{Label: "TLS", Value: "JA4 " + text(r.TLS.JA4, 40) + " (the newest)"})
		}
	}
	return rep
}

// BuildMany makes the report of several decisions, newest first; scope
// says how they were picked.
func BuildMany(evs []events.Event, detail, note, scope string) page.Report {
	m := NewMany(detail)
	for i := range evs {
		m.Add(&evs[i])
	}
	return m.Report(note, scope)
}
