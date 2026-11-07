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
	"strings"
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
		if m.Mode != engine.ModeEnforce {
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
			if m.Rule == rule && m.Mode == engine.ModeEnforce {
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

// MaxMany bounds the decisions in one report.
const MaxMany = 50

// BuildMany makes the report of several decisions, newest first, that scope
// says how they were picked: a client's, a network's, a path's. What they
// have in common is said once (the client, the rules with how often they
// applied, what to do); each decision gets a line of its own.
func BuildMany(evs []events.Event, detail, note, scope string) page.Report {
	rep := page.Report{Detail: detail, Note: strings.TrimSpace(note), Scope: text(scope, 300)}
	if len(evs) == 0 {
		return rep
	}
	newest, oldest := &evs[0], &evs[len(evs)-1]
	rep.Time, rep.Until = oldest.Request.Time, newest.Request.Time
	hosts, ips, actions := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range evs {
		r := &evs[i].Request
		hosts[engine.NormalizeHost(r.Host)] = true // shop.example.com and shop.example.com:443 are one site
		ips[r.ClientIP] = true
		actions[string(evs[i].Decision.Action)] = true
	}
	rep.Host = text(newest.Request.Host, 253)
	if len(hosts) > 1 {
		rep.Host = fmt.Sprintf("%d sites", len(hosts))
	}
	if len(actions) == 1 {
		rep.Action = string(newest.Decision.Action)
	}

	// The client: all of it when it is one, else what they share.
	if len(ips) == 1 {
		rep.Client = clientFacts(&newest.Request, detail)
	} else {
		rep.Client = []page.Fact{{Label: "Addresses", Value: fmt.Sprintf("%d different", len(ips))}}
		same := func(get func(*engine.Request) string) string {
			v := get(&evs[0].Request)
			for i := range evs {
				if get(&evs[i].Request) != v {
					return ""
				}
			}
			return v
		}
		if v := same(func(r *engine.Request) string { return r.Client.Country }); v != "" {
			rep.Client = append(rep.Client, page.Fact{Label: "Country", Value: v})
		}
		if v := same(func(r *engine.Request) string { return r.Client.ASOrg }); v != "" {
			rep.Client = append(rep.Client, page.Fact{Label: "Network", Value: text(v, 120)})
		}
		if v := same(func(r *engine.Request) string { return r.Client.Category }); v != "" {
			rep.Client = append(rep.Client, page.Fact{Label: "Client", Value: Category(v)})
		}
	}

	// The rules, by how often each applied; the advice of all, once each.
	type tally struct {
		label, value string
		n            int
	}
	var order []string
	counts := map[string]*tally{}
	seen := map[string]bool{}
	var advices []string
	for i := range evs {
		e := &evs[i]
		r := &e.Request
		it := page.Item{Time: r.Time, Request: requestText(r, detail), Status: r.Status,
			Action: string(e.Decision.Action), Reference: r.ID}
		if len(hosts) > 1 {
			it.Host = text(r.Host, 253)
		}
		if len(ips) > 1 {
			it.Request = address(r.ClientIP, detail) + "  " + it.Request
		}
		var why []string
		for _, f := range rules(e, Summary) {
			why = append(why, f.Value)
			key := f.Label + "\x00" + f.Value
			if counts[key] == nil {
				counts[key] = &tally{label: f.Label, value: f.Value}
				order = append(order, key)
			}
			counts[key].n++
		}
		if detail == Technical {
			why = append([]string{fmt.Sprintf("score %d", e.Decision.Score)}, why...)
		}
		it.Why = text(strings.Join(why, "; "), 400)
		rep.Items = append(rep.Items, it)
		for _, a := range advice(e) {
			if !seen[a] {
				seen[a] = true
				advices = append(advices, a)
			}
		}
	}
	for _, key := range order {
		c := counts[key]
		v := c.value
		if c.n > 1 {
			v = fmt.Sprintf("%s (%d times)", v, c.n)
		}
		rep.Rules = append(rep.Rules, page.Fact{Label: c.label, Value: v})
	}
	// The closing advice goes last.
	for i, a := range advices {
		if a == closing {
			advices = append(append(advices[:i:i], advices[i+1:]...), a)
			break
		}
	}
	rep.Advice = advices

	if detail == Technical {
		r := &newest.Request
		if ua := r.Headers["user-agent"]; ua != "" && len(ips) == 1 {
			rep.Technical = append(rep.Technical, page.Fact{Label: "User-Agent", Value: text(ua, 400) + " (the newest)"})
		}
		if r.TLS.Present && len(ips) == 1 {
			rep.Technical = append(rep.Technical, page.Fact{Label: "TLS", Value: "JA4 " + text(r.TLS.JA4, 40) + " (the newest)"})
		}
	}
	return rep
}
