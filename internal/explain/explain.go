// Package explain writes a decision as text: what tempeh ctl why prints, and
// what the dashboard copies.
package explain

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/lookup"
)

// Write prints a human-readable decision trace. Every value a client could
// have sent goes through Clean.
func Write(w io.Writer, e *events.Event) {
	r, d := &e.Request, &e.Decision
	fmt.Fprintf(w, "Request %s at %s\n", r.ID, r.Time.Format(time.RFC3339))
	fmt.Fprintf(w, "  %s %s://%s%s  %s\n", Clean(r.Method), Clean(r.Scheme), Clean(r.Host), Clean(r.URI()), Clean(r.Proto))
	fmt.Fprintf(w, "  client %s  category=%s family=%s bot_score=%d", r.ClientIP, Clean(r.Client.Category), Clean(r.Client.UAFamily), r.Client.BotScore)
	if r.Client.Bot != "" {
		fmt.Fprintf(w, " bot=%s", Clean(r.Client.Bot))
	}
	fmt.Fprintf(w, "\n  user-agent: %q\n", r.Headers["user-agent"])
	lookedUp(w, &r.Client)
	if c := &r.Client; c.Operator != "" {
		fmt.Fprintf(w, "  operator: %s", Clean(c.Operator))
		if c.AIPurpose != "" {
			fmt.Fprintf(w, " (%s)", Clean(c.AIPurpose))
		}
		switch {
		case c.VerifiedBy != "":
			fmt.Fprintf(w, ", verified by %s", strings.ReplaceAll(c.VerifiedBy, "_", " "))
			if c.SignatureAgent != "" {
				fmt.Fprintf(w, " from %s", Clean(c.SignatureAgent))
			}
		case c.Verifiable:
			fmt.Fprint(w, ", NOT verified although the operator documents how")
		default:
			fmt.Fprint(w, ", not verifiable")
		}
		fmt.Fprintln(w)
	}
	if r.TLS.Present {
		fmt.Fprintf(w, "  tls: ja4=%s alpn=%s grease=%v sni=%s", Clean(r.TLS.JA4), Clean(r.TLS.ALPN), r.TLS.GREASE, Clean(r.TLS.SNI))
		if r.TLS.Version != "" {
			fmt.Fprintf(w, " version=%q", Clean(r.TLS.Version))
		}
		if r.TLS.RTTms > 0 {
			fmt.Fprintf(w, " rtt=%.1fms", r.TLS.RTTms)
		}
		fmt.Fprintln(w)
		// What the hello offered, by name where it is known.
		if raw, ok := fingerprint.ParseJA4R(r.TLS.JA4R); ok {
			names := make([]string, len(raw.Ciphers))
			for i, c := range raw.Ciphers {
				names[i] = cmp.Or(fingerprint.HexName(c), "0x"+c)
			}
			fmt.Fprintf(w, "  ciphers: %s\n", strings.Join(names, " "))
			fmt.Fprintf(w, "  extensions: %s\n", strings.Join(raw.Extensions, ","))
			if len(raw.Sigs) > 0 {
				fmt.Fprintf(w, "  signature algorithms: %s\n", strings.Join(raw.Sigs, ","))
			}
		}
	}
	if t := &r.TCP; t.Present {
		fmt.Fprintf(w, "  tcp: %s os=%s ttl=%d hops=%d rtt=%.1fms", Clean(t.Fingerprint), cmp.Or(t.OS, "unknown"), t.TTL, t.Hops, t.RTTms)
		if c := &r.Client; c.RTTGapms > 0 {
			fmt.Fprintf(w, " gap=%.1fms", c.RTTGapms)
		}
		fmt.Fprintln(w)
	}
	if h := &r.HTTP2; h.Present {
		fmt.Fprintf(w, "  h2: %s", Clean(h.Fingerprint))
		if len(h.HeaderOrder) > 0 {
			fmt.Fprintf(w, " headers=%s", Clean(strings.Join(h.HeaderOrder, ",")))
		}
		fmt.Fprintln(w)
	}
	if h := &r.HTTP1; h.Present {
		fmt.Fprintf(w, "  h1: %s headers=%s\n", Clean(h.Fingerprint), Clean(strings.Join(h.HeaderOrder, ",")))
	}
	if c := &r.Client; len(c.BrowserGaps) > 0 || c.UAOSMismatch || c.UAH2Mismatch || c.EarlyRetries1m > 0 || c.Returning {
		var notes []string
		if len(c.BrowserGaps) > 0 {
			notes = append(notes, "lacks what its browser sends: "+strings.Join(c.BrowserGaps, ", "))
		}
		if c.UAOSMismatch {
			notes = append(notes, "user-agent names another OS than its TCP stack")
		}
		if c.UAH2Mismatch {
			notes = append(notes, "user-agent names a browser whose HTTP/2 stack orders its pseudo-headers otherwise")
		}
		if c.EarlyRetries1m > 0 {
			notes = append(notes, fmt.Sprintf("%d requests in the last minute before Retry-After had passed", c.EarlyRetries1m))
		}
		if c.Returning {
			notes = append(notes, "came back with its visitor cookie")
		}
		fmt.Fprintf(w, "  signals: %s\n", Clean(strings.Join(notes, "; ")))
	}
	if notes := engine.InjectionNotes(r.QuerySQLi, r.QueryXSS); len(notes) > 0 {
		fmt.Fprintf(w, "  query parameters: %s\n", Clean(strings.Join(notes, ", ")))
	}
	if b := r.Body.Summary(); b != "" {
		fmt.Fprintf(w, "  body: %s\n", Clean(b))
	}
	if r.Robots != "" {
		fmt.Fprintf(w, "  robots.txt: %s for %s\n", r.Robots, Clean(r.Client.Bot))
	}
	if r.Backend != "" {
		fmt.Fprintf(w, "  route: %s\n", Clean(r.Backend))
	}
	if r.Client.Onion {
		fmt.Fprintln(w, "  onion: through Tor; the address is the visitor's circuit")
	}
	if m := &r.MCP; m.Endpoint != "" {
		fmt.Fprintf(w, "  mcp: %s, %s", Clean(m.Endpoint), Clean(m.Kind))
		if len(m.Methods) > 0 {
			fmt.Fprintf(w, ", methods %s", Clean(strings.Join(m.Methods, " ")))
		}
		if len(m.Tools) > 0 {
			fmt.Fprintf(w, ", tools %s", Clean(strings.Join(m.Tools, " ")))
		}
		if m.Kind == "message" && !m.Valid {
			fmt.Fprint(w, ", not JSON-RPC")
		}
		fmt.Fprintln(w)
	}
	if l := &r.Login; l.Attempt {
		outcome := "not failed"
		if l.Failed {
			outcome = "failed"
		}
		fmt.Fprintf(w, "  login: %s, %s; this client %d tries, %d accounts, %d failures\n", Clean(l.Endpoint), outcome,
			l.ClientAttempts, l.ClientAccounts, l.ClientFailures)
	}
	if a := &r.API; a.Name != "" {
		fmt.Fprintf(w, "  api: %s", Clean(a.Name))
		switch a.Unknown {
		case "path":
			fmt.Fprint(w, ", no such path in its OpenAPI document")
		case "method":
			fmt.Fprintf(w, ", the path has no %s in its OpenAPI document", Clean(r.Method))
		default:
			fmt.Fprintf(w, ", operation %s", Clean(a.Operation))
		}
		if a.BodyUnchecked {
			fmt.Fprint(w, ", body too large to check")
		}
		fmt.Fprintln(w)
		for _, v := range a.Violations {
			fmt.Fprintf(w, "    %s\n", Clean(v))
		}
	}
	if sw := &r.Swarm; sw.ID != "" {
		fmt.Fprintf(w, "  swarm %s: %d requests from %d clients in the last minute, spread %.2f, %.0f%% without cookie, %.0f%% returning, %.0f%% without referer, %.0f%% refused, penalty %.0f, cost %d\n",
			sw.ID, sw.Rate1m, sw.IPs1m, sw.Spread, sw.Cookieless*100, sw.Returning*100, sw.Refererless*100, sw.Blocked*100, sw.Penalty, sw.Cost1m)
	}
	if a := &r.Anomaly; a.Host || a.Route || len(a.New) > 0 {
		var where []string
		if a.Host {
			where = append(where, "host")
		}
		if a.Route {
			where = append(where, "route")
		}
		line := "  anomaly:"
		if len(where) > 0 {
			line += " open on its " + strings.Join(where, " and ") + " (" + strings.Join(a.Metrics, ", ") + ")"
		}
		if len(a.New) > 0 {
			if len(where) > 0 {
				line += ";"
			}
			line += " new to the host: " + strings.Join(a.New, ", ")
		}
		fmt.Fprintln(w, line)
	}
	if c := &r.Client; c.Net != "" {
		fmt.Fprintf(w, "  network %s: %d requests from %d clients in the last minute, %d requests from %d clients that look alike, penalty %.0f\n",
			c.Net, c.NetRate1m, c.NetClients1m, c.NetAlikeRate1m, c.NetAlikeClients1m, c.NetPenalty)
	}
	if r.Cost > 0 {
		fmt.Fprintf(w, "  cost: %d expected", r.Cost)
		if r.CostSpent > 0 {
			fmt.Fprintf(w, ", %d spent", r.CostSpent)
		}
		fmt.Fprintf(w, " (route %s); client %d in the last minute\n", Clean(r.Route), r.Client.Cost1m)
	}
	if r.Client.UATLSMismatch {
		fmt.Fprintln(w, "  ! user-agent claims a browser the TLS handshake does not match")
	}
	fmt.Fprintf(w, "  behaviour: rate_1m=%d not_found_1m=%d errors_1m=%d distinct_paths_1m=%d penalty=%.1f\n",
		r.Client.Rate1m, r.Client.NotFound1m, r.Client.Errors1m, r.Client.DistinctPaths1m, r.Client.Penalty)

	fmt.Fprintf(w, "\nDecision: %s  (score %d", strings.ToUpper(string(d.Action)), d.Score)
	if d.Reason != "" {
		fmt.Fprintf(w, ", reason: %s", Clean(d.Reason))
	}
	fmt.Fprintln(w, ")")
	if d.ShadowAction != d.Action || d.ShadowScore != d.Score {
		fmt.Fprintf(w, "  with shadow rules enforced: %s (score %d)\n", d.ShadowAction, d.ShadowScore)
	}
	if d.Trusted != "" && d.Action == engine.ActionAllow && (slices.ContainsFunc(d.Matches, overruled) || slices.ContainsFunc(e.ResponseMatches, overruled)) {
		fmt.Fprintf(w, "  your allow rule %s decided: the other rules that matched did nothing, and count nowhere\n", Clean(d.Trusted))
	}
	printMatches := func(title string, ms []engine.Match) {
		if len(ms) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s:\n", title)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, m := range ms {
			effect := string(m.Action)
			if m.Action == engine.ActionScore {
				effect = fmt.Sprintf("%+d", m.Score) // -20 for a bonus, not +-20
			}
			title := Clean(m.Title)
			switch {
			case m.Exception != "":
				effect = "(" + effect + ") excepted"
				title = strings.TrimSpace(title + " (excepted: " + Clean(m.Exception) + ")")
			case m.Overruled:
				effect = "(" + effect + ") overruled"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", effect, m.Mode, m.Source, Short(m.Rule, 36), title)
		}
		tw.Flush()
	}
	printMatches("Matched rules", d.Matches)
	printMatches("Matched after the response (added to the client's reputation)", e.ResponseMatches)
	for _, err := range d.Errors {
		fmt.Fprintln(w, "  rule error:", Clean(err))
	}
	fmt.Fprintf(w, "\nResponse status %d %s, handled in %.2f ms", r.Status, http.StatusText(r.Status), e.DurationMS)
	if e.Node != "" {
		fmt.Fprintf(w, " by worker %s", Clean(e.Node))
	}
	fmt.Fprintln(w)
}

// Clean neutralizes what a terminal would interpret, and what makes text
// look like other text, as the dashboard's clean() does: control characters
// become \xNN; bidi overrides and isolates (a path with U+202E reads
// backwards), zero-width characters, the soft hyphen and line separators
// \uNNNN; invalid UTF-8 the replacement character.
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if strings.IndexFunc(s, unsafe) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case isCtl(r):
			fmt.Fprintf(&b, "\\x%02x", r)
		case unsafe(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isCtl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) }

func unsafe(r rune) bool {
	return isCtl(r) || r == 0xad || r == 0x61c || r >= 0x200b && r <= 0x200f || r >= 0x2028 && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x2069 || r == 0xfeff
}

// Short shortens s to n runes for table cells, after cleaning it.
func Short(s string, n int) string {
	s = Clean(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// lookedUp prints what the lookups said of the client, for those that were
// asked: a third party's words, cleaned and cut.
func lookedUp(w io.Writer, c *engine.ClientInfo) {
	if len(c.Lookups) == 0 {
		return
	}
	// The definitions say the services' titles and their fields' order and
	// types; where there are none (tempeh ctl why, which loads no
	// configuration), the answer is printed as it came, by name.
	defs := map[string]engine.LookupDef{}
	for _, d := range engine.LookupDefs() {
		defs[d.ID] = d
	}
	ids := make([]string, 0, len(c.Lookups))
	for id := range c.Lookups {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		l, d := c.Lookups[id], defs[id]
		title := cmp.Or(d.Title, id)
		if !l.Found {
			fmt.Fprintf(w, "  %s: knows nothing of the address\n", Clean(title))
			continue
		}
		var parts []string
		if d.ID != "" {
			for _, f := range d.Fields {
				v, ok := lookup.Retype(f, l.Values[f.Name]) // as it came: typed, or through JSON
				if s := lookupWords(v); ok && s != "" {
					parts = append(parts, f.Name+"="+s)
				}
			}
		} else {
			names := make([]string, 0, len(l.Values))
			for n := range l.Values {
				names = append(names, n)
			}
			slices.Sort(names)
			for _, n := range names {
				if s := lookupWords(l.Values[n]); s != "" {
					parts = append(parts, Short(Clean(n), 32)+"="+s)
				}
			}
		}
		fmt.Fprintf(w, "  %s: found %s\n", Clean(title), strings.Join(parts, " "))
	}
}

// lookupWords is a lookup field's value in a few words; "" for one that
// holds nothing.
func lookupWords(v any) string {
	switch x := v.(type) {
	case []any: // through JSON, without a definition to say its type
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, fmt.Sprint(e))
		}
		return lookupWords(out)
	case bool:
		return fmt.Sprint(x)
	case int64, float64:
		return fmt.Sprint(x)
	case string:
		return strings.ReplaceAll(Short(Clean(x), 64), " ", "_")
	case []string:
		if len(x) == 0 {
			return ""
		}
		items := x[:min(len(x), 8)]
		out := make([]string, len(items))
		for i, s := range items {
			out[i] = strings.ReplaceAll(Short(Clean(s), 32), " ", "_")
		}
		s := strings.Join(out, ",")
		if len(x) > 8 {
			s += fmt.Sprintf(",+%d", len(x)-8)
		}
		return s
	case []int64:
		if len(x) == 0 {
			return ""
		}
		items := x[:min(len(x), 8)]
		out := make([]string, len(items))
		for i, n := range items {
			out[i] = fmt.Sprint(n)
		}
		s := strings.Join(out, ",")
		if len(x) > 8 {
			s += fmt.Sprintf(",+%d", len(x)-8)
		}
		return s
	}
	return ""
}

// overruled says whether an allow rule overruled m.
func overruled(m engine.Match) bool { return m.Overruled }
