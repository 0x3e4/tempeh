package search

import (
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/stats"
)

var negInf, posInf = math.Inf(-1), math.Inf(1)

type fieldKind uint8

const (
	textField fieldKind = iota
	numberField
	addrField
	boolField
	timeField
)

// Field is a field a query can name.
type Field struct {
	// Name is the field as log shipping names it, and log systems with it.
	Name string
	// Aliases are shorter names: ip for client_ip.
	Aliases []string
	kind    fieldKind
	// held: log systems hold the field as matched here (a value of its
	// own, compared whole), so a search of older decisions can ask them for
	// the value (canon makes it so).
	held  bool
	canon func(string) string
	text  func(*events.Event) []string
	num   func(*events.Event) (float64, bool) // false: not set
}

// timestamp is when a decision was made, as GELF and Graylog name it: a
// time, a comparison or a range of them (time.go).
var timestamp = &Field{Name: "timestamp", Aliases: []string{"time"}, kind: timeField}

func one(f func(*events.Event) string) func(*events.Event) []string {
	return func(e *events.Event) []string { return []string{f(e)} }
}

// fields are what a query can name, as log shipping (logship.eventRecord)
// names them.
var fields = []*Field{
	timestamp,
	{Name: "request_id", Aliases: []string{"id"}, text: one(func(e *events.Event) string { return e.Request.ID })},
	{Name: "client_ip", Aliases: []string{"ip"}, kind: addrField, held: true,
		text: one(func(e *events.Event) string { return e.Request.ClientIP })},
	{Name: "method", text: one(func(e *events.Event) string { return e.Request.Method })},
	{Name: "scheme", text: one(func(e *events.Event) string { return e.Request.Scheme })},
	{Name: "http_host", Aliases: []string{"host"}, text: one(func(e *events.Event) string { return stats.Host(e.Request.Host) })},
	// The path as sent, and as the stats list it (decoded, dot segments
	// resolved): a path from the top lists finds its decisions.
	{Name: "path", text: func(e *events.Event) []string {
		return []string{e.Request.Path, stats.PathKey(e.Request.Path)}
	}},
	{Name: "query", text: one(func(e *events.Event) string { return e.Request.Query })},
	{Name: "proto", text: one(func(e *events.Event) string { return e.Request.Proto })},
	{Name: "status", kind: numberField, held: true, num: func(e *events.Event) (float64, bool) {
		return float64(e.Request.Status), e.Request.Status != 0
	}},
	{Name: "action", held: true, canon: strings.ToLower,
		text: one(func(e *events.Event) string { return string(e.Decision.Action) })},
	{Name: "score", kind: numberField, held: true, num: func(e *events.Event) (float64, bool) {
		return float64(e.Decision.Score), true
	}},
	{Name: "reason", text: one(func(e *events.Event) string { return e.Decision.Reason })},
	// What shadow rules would have done, where that differs: log shipping
	// sends it then only.
	{Name: "shadow_action", held: true, canon: strings.ToLower, text: one(func(e *events.Event) string {
		if e.Decision.ShadowAction == e.Decision.Action {
			return ""
		}
		return string(e.Decision.ShadowAction)
	})},
	{Name: "rules", Aliases: []string{"rule"}, text: func(e *events.Event) []string {
		var out []string
		for _, ms := range [][]engine.Match{e.Decision.Matches, e.ResponseMatches} {
			for _, m := range ms {
				if !m.Overruled {
					out = append(out, m.Rule)
				}
			}
		}
		return out
	}},
	// The allow rule that decided, and the rules it overruled: they did
	// nothing, so rules does not hold them.
	{Name: "trusted", text: one(func(e *events.Event) string { return e.Decision.Trusted })},
	{Name: "overruled", text: func(e *events.Event) []string {
		var out []string
		for _, ms := range [][]engine.Match{e.Decision.Matches, e.ResponseMatches} {
			for _, m := range ms {
				if m.Overruled {
					out = append(out, m.Rule)
				}
			}
		}
		return out
	}},
	{Name: "ban", text: one(func(e *events.Event) string { return e.Ban })},
	{Name: "category", text: one(func(e *events.Event) string { return e.Request.Client.Category })},
	{Name: "ua_family", text: one(func(e *events.Event) string { return e.Request.Client.UAFamily })},
	{Name: "bot", text: one(func(e *events.Event) string { return e.Request.Client.Bot })},
	// Whether a bot's claim held: set for bots only, as log shipping sends
	// it.
	{Name: "bot_verified", kind: boolField, held: true, text: one(func(e *events.Event) string {
		if e.Request.Client.Bot == "" {
			return ""
		}
		return strconv.FormatBool(e.Request.Client.BotVerified)
	})},
	{Name: "country", held: true, canon: strings.ToUpper,
		text: one(func(e *events.Event) string { return e.Request.Client.Country })},
	{Name: "asn", kind: numberField, held: true, num: func(e *events.Event) (float64, bool) {
		return float64(e.Request.Client.ASN), e.Request.Client.ASN != 0
	}},
	{Name: "backend", text: one(func(e *events.Event) string { return e.Request.Backend })},
	{Name: "proxy", text: one(func(e *events.Event) string { return e.Request.Proxy })},
	{Name: "proxy_proof", text: one(func(e *events.Event) string { return e.Request.ProxyProof })},
	{Name: "swarm", text: one(func(e *events.Event) string { return e.Request.Swarm.ID })},
	// An agent attack framework's step number in the request, and its word
	// (campaign.IntentOf): an agent run's decisions are its steps in a range.
	{Name: "intent_family", text: one(func(e *events.Event) string {
		in, _ := campaign.IntentOf(&e.Request)
		return in.Family
	})},
	{Name: "intent_step", kind: numberField, num: func(e *events.Event) (float64, bool) {
		in, ok := campaign.IntentOf(&e.Request)
		return float64(in.Step), ok
	}},
	{Name: "user_agent", Aliases: []string{"ua"}, text: one(func(e *events.Event) string { return e.Request.Headers["user-agent"] })},
	{Name: "ja4", text: one(func(e *events.Event) string { return e.Request.TLS.JA4 })},
	{Name: "ja4_r", text: one(func(e *events.Event) string { return e.Request.TLS.JA4R })},
	{Name: "tls_version", text: one(func(e *events.Event) string { return e.Request.TLS.Version })},
	{Name: "alpn", text: one(func(e *events.Event) string { return e.Request.TLS.ALPN })},
	// The key exchange agreed, and whether it and the hello were
	// post-quantum: set where tempeh ended TLS itself, as log shipping
	// sends them.
	{Name: "tls_group", held: true, text: one(func(e *events.Event) string { return e.Request.TLS.Group })},
	{Name: "tls_pq", kind: boolField, held: true, text: one(func(e *events.Event) string {
		if e.Request.TLS.Group == "" {
			return ""
		}
		return strconv.FormatBool(e.Request.TLS.PQ)
	})},
	{Name: "tls_pq_offered", kind: boolField, held: true, text: one(func(e *events.Event) string {
		if e.Request.TLS.Group == "" {
			return ""
		}
		return strconv.FormatBool(e.Request.TLS.PQOffered)
	})},
	// The cipher suites the hello offered, as ja4_r has them: each by its
	// hex code and, where it is known, by its name.
	{Name: "cipher", text: func(e *events.Event) []string {
		raw, ok := fingerprint.ParseJA4R(e.Request.TLS.JA4R)
		if !ok {
			return nil
		}
		out := make([]string, 0, 2*len(raw.Ciphers))
		for _, c := range raw.Ciphers {
			out = append(out, c)
			if n := fingerprint.HexName(c); n != "" {
				out = append(out, n)
			}
		}
		return out
	}},
	{Name: "sni", text: one(func(e *events.Event) string { return e.Request.TLS.SNI })},
	{Name: "api", text: one(func(e *events.Event) string { return e.Request.API.Name })},
	{Name: "api_operation", Aliases: []string{"op"}, text: one(func(e *events.Event) string { return e.Request.API.Operation })},
	// An endpoint, or a call as the MCP calls list names it.
	{Name: "mcp_endpoint", Aliases: []string{"mcp"}, text: func(e *events.Event) []string {
		return []string{e.Request.MCP.Endpoint, edge.MCPCall(&e.Request.MCP)}
	}},
	// A login endpoint's attempts, as Logins names the endpoint (its host and
	// path), whether one failed, and the account it named: a pseudonym with
	// privacy.addresses: pseudonymize. Log shipping sends the first two;
	// the account is in the whole decision (include_event) only.
	{Name: "login", text: one(func(e *events.Event) string {
		if !e.Request.Login.Attempt {
			return ""
		}
		return e.Request.Login.Endpoint
	})},
	{Name: "login_failed", kind: boolField, held: true, text: one(func(e *events.Event) string {
		if !e.Request.Login.Attempt {
			return ""
		}
		return strconv.FormatBool(e.Request.Login.Failed)
	})},
	{Name: "login_account", text: func(e *events.Event) []string {
		l := e.Request.Login
		if !l.Attempt {
			return nil
		}
		return append([]string{l.Account}, l.Accounts...)
	}},
	// What was new about a login's place for its account (login.unusual):
	// new_country, datacenter, tor. The session's requests carry it as
	// session.login_unusual, found by session:.
	{Name: "login_unusual", text: func(e *events.Event) []string { return e.Request.Login.Unusual }},
	// The session a good login started (a pseudonym of its cookie): the
	// requests that carried it, the login whose answer started it, and the
	// answer that set its cookie anew.
	{Name: "session", text: func(e *events.Event) []string {
		s := e.Request.Session
		out := append([]string{}, s.Moved...)
		if s.ID != "" {
			out = append(out, s.ID)
		}
		for _, st := range s.Started {
			if _, id, ok := strings.Cut(st, "="); ok {
				out = append(out, id)
			}
		}
		return out
	}},
	// What was done with the answer to a request an agent asked Markdown
	// for (markdown.hosts): converted, native, not_html, too_large, unread, busy.
	{Name: "markdown", held: true, text: one(func(e *events.Event) string { return e.Markdown })},
	// What the cache did for a request on a host it keeps (cache.hosts): hit,
	// miss, expired, revalidated, updating, stale, bypass, dynamic; and why.
	{Name: "cache", held: true, text: one(func(e *events.Event) string { return e.Cache })},
	{Name: "cache_reason", held: true, text: one(func(e *events.Event) string { return e.CacheReason })},
	// The media type of the answer the client got: text/html, application/json.
	{Name: "content_type", held: true, text: one(func(e *events.Event) string { return e.ContentType })},
	{Name: "node", Aliases: []string{"worker"}, text: one(func(e *events.Event) string { return e.Node })},
	{Name: "duration_ms", kind: numberField, num: func(e *events.Event) (float64, bool) { return e.DurationMS, true }},
	// What the upstream took to its answer's first byte, in ms (only those
	// it answered), and why it gave none: connect, timeout, tls, closed,
	// no_server, other.
	{Name: "upstream_ms", kind: numberField, num: func(e *events.Event) (float64, bool) { return e.Upstream.MS, e.Upstream.MS > 0 }},
	{Name: "upstream_error", held: true, text: one(func(e *events.Event) string { return e.Upstream.Error })},
}

var byName = func() map[string]*Field {
	m := map[string]*Field{}
	for _, f := range fields {
		for _, n := range append([]string{f.Name}, f.Aliases...) {
			if m[n] != nil {
				panic("search: two fields named " + n)
			}
			m[n] = f
		}
	}
	return m
}()

// lookup finds a field by its name or an alias, ignoring case: one log
// shipping always names, a request header, or a lookup field of the
// definitions in effect.
func lookup(name string) *Field {
	name = strings.ToLower(name)
	if f := byName[name]; f != nil {
		return f
	}
	if h := headerName(name); h != "" {
		return headerField(h)
	}
	return lookupTableNow().byName[name]
}

// A request header is a field by its name: headers.<name>, as log
// shipping's include_headers sends them, or header.<name>. Its value is
// the header as the decision keeps it: values sent twice joined by ", ",
// one redact_headers names as [redacted], a cookie as its names only.
var headerPrefixes = []string{"headers.", "header."}

// maxHeaderName bounds a header's name in a query: longer ones are not
// kept by a decision under their name anyway (events.maxShortBytes is
// longer, but no header worth a search is).
const maxHeaderName = 64

// headerName is the header a field's name names, in lowercase as the
// decisions keep it, or "": letters, digits, - and _ (and dots) after the
// prefix.
func headerName(name string) string {
	low := strings.ToLower(name)
	for _, p := range headerPrefixes {
		h, ok := strings.CutPrefix(low, p)
		if !ok {
			continue
		}
		if h == "" || len(h) > maxHeaderName {
			return ""
		}
		for _, r := range h {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return ""
			}
		}
		return h
	}
	return ""
}

func headerField(h string) *Field {
	return &Field{Name: "headers." + h, text: one(func(e *events.Event) string { return e.Request.Headers[h] })}
}

// Names lists the fields' names.
func Names() []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f.Name
	}
	return out
}

func numberNames() []string {
	var out []string
	for _, f := range fields {
		if f.kind == numberField {
			out = append(out, f.Name)
		}
	}
	return append(out, lookupTableNow().nums...)
}

// check reads a word's value as the field takes it.
func (f *Field) check(t *term) error {
	switch f.kind {
	case numberField:
		if t.glob {
			return fmt.Errorf("%s: a number, or a range such as [400 TO 499]", f.Name)
		}
		// status:4xx, a class, as the API's status= takes it.
		if f.Name == "status" && len(t.low) == 3 && t.low[1:] == "xx" && t.low[0] >= '1' && t.low[0] <= '5' {
			lo := float64(t.low[0]-'0') * 100
			t.kind, t.lo, t.hi, t.incLo, t.incHi = rng, lo, lo+99, true, true
			return nil
		}
		v, err := f.number(t.text)
		if err != nil {
			return err
		}
		t.kind, t.lo, t.hi, t.incLo, t.incHi = rng, v, v, true, true
	case boolField:
		if t.low != "true" && t.low != "false" {
			return fmt.Errorf("%s: true or false", f.Name)
		}
	case addrField:
		switch {
		case t.glob, privacy.IsPseudonym(t.low):
		default:
			p, err := netip.ParsePrefix(t.text)
			if err != nil {
				a, aerr := netip.ParseAddr(t.text)
				if aerr != nil {
					return fmt.Errorf("%s: an address, a network such as 203.0.113.0/24, or a pattern such as 203.0.113.*", f.Name)
				}
				p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
			}
			t.addr = netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), p.Addr().Unmap().BitLen())).Masked()
		}
	default:
		if f.Name == "http_host" && !t.glob {
			t.low = stats.Host(t.low)
		}
	}
	return nil
}

// Network reports the network a client_ip value names, when it names more
// than one address: privacy.addresses: pseudonymize keeps no address to
// match it with.
func (t Term) Network() bool {
	if t.Field != "client_ip" {
		return false
	}
	if t.Pattern {
		return true
	}
	p, err := netip.ParsePrefix(t.Value)
	return err == nil && p.Bits() < p.Addr().Unmap().BitLen()
}

// Address reports whether the value is one address.
func (t Term) Address() bool {
	_, err := netip.ParseAddr(t.Value)
	return err == nil && !t.Pattern
}
