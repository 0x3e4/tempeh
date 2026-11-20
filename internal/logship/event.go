package logship

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// Event filters: which decisions an output ships.
const (
	EventsNotable = "notable" // anything a rule matched, or not a plain allow (default)
	EventsBlocked = "blocked" // blocked, tarpitted or sent into the labyrinth
	EventsAll     = "all"     // every request
)

func eventWanted(filter string, ev *events.Event) bool {
	d := &ev.Decision
	switch filter {
	case EventsAll:
		return true
	case EventsBlocked:
		return d.Action == engine.ActionBlock || d.Action == engine.ActionTarpit || d.Action == engine.ActionLabyrinth
	default:
		return d.Action != engine.ActionAllow || d.ShadowAction != engine.ActionAllow ||
			len(d.Matches) > 0 || len(ev.ResponseMatches) > 0 || ev.Ban != ""
	}
}

// eventRecord flattens an event into the fields log systems index well,
// and with full the whole event as JSON (Record.Full). The event has
// already been redacted and bounded by the event log.
func eventRecord(ev *events.Event, headers, full bool) *Record {
	r, d, c := &ev.Request, &ev.Decision, &ev.Request.Client
	level := slog.LevelInfo
	switch {
	case d.Action == engine.ActionBlock || d.Action == engine.ActionTarpit || d.Action == engine.ActionLabyrinth:
		level = slog.LevelWarn
	case eventWanted(EventsNotable, ev):
		level = LevelNotice
	}
	var rules []string
	for _, m := range d.Matches {
		rules = append(rules, m.Rule)
	}
	for _, m := range ev.ResponseMatches {
		rules = append(rules, m.Rule)
	}
	msg := fmt.Sprintf("%s %s %s%s", d.Action, r.Method, r.Host, cut(r.Path, 200))
	if r.Status > 0 {
		msg += fmt.Sprintf(" %d", r.Status)
	}
	if len(rules) > 0 {
		msg += fmt.Sprintf(" score=%d rules=%s", d.Score, strings.Join(rules, ","))
	}

	fs := []Field{
		{"request_id", r.ID},
		{"client_ip", r.ClientIP},
		{"method", r.Method},
		{"scheme", r.Scheme},
		{"http_host", r.Host},
		{"path", r.Path},
	}
	add := func(k string, v any) { fs = append(fs, Field{k, v}) }
	if r.Query != "" {
		add("query", r.Query)
	}
	add("proto", r.Proto)
	if r.Status > 0 {
		add("status", r.Status)
	}
	add("action", string(d.Action))
	add("score", d.Score)
	if d.Reason != "" {
		add("reason", d.Reason)
	}
	if d.ShadowAction != d.Action {
		add("shadow_action", string(d.ShadowAction))
		add("shadow_score", d.ShadowScore)
	}
	if len(rules) > 0 {
		add("rules", rules)
	}
	if ev.Ban != "" {
		add("ban", ev.Ban)
	}
	add("category", c.Category)
	add("ua_family", c.UAFamily)
	if c.Bot != "" {
		add("bot", c.Bot)
		add("bot_verified", c.BotVerified)
		add("bot_verifiable", c.Verifiable)
	}
	if c.Country != "" {
		add("country", c.Country)
	}
	if c.ASN != 0 {
		add("asn", int64(c.ASN))
	}
	if r.Backend != "" {
		add("backend", r.Backend)
	}
	if r.API.Name != "" {
		add("api", r.API.Name)
		if r.API.Operation != "" {
			add("api_operation", r.API.Operation)
		}
		if r.API.Unknown != "" {
			add("api_unknown", r.API.Unknown)
		}
	}
	if r.MCP.Endpoint != "" {
		add("mcp_endpoint", r.MCP.Endpoint)
	}
	if ua := r.Headers["user-agent"]; ua != "" {
		add("user_agent", ua)
	}
	if r.TLS.Present {
		add("ja4", r.TLS.JA4)
		add("tls_version", r.TLS.Version)
		if r.TLS.SNI != "" {
			add("sni", r.TLS.SNI)
		}
	}
	// GreyNoise's answer, when greynoise looked the client up: only then,
	// so a tempeh without it ships no such fields.
	if g := c.GreyNoise; g != nil {
		if g.Seen {
			class := g.Classification
			if class == "" {
				class = "unknown"
			}
			add("greynoise", class)
			add("greynoise_noise", g.Noise)
			add("greynoise_riot", g.RIOT)
		} else {
			add("greynoise", "not_seen")
		}
		if g.Name != "" {
			add("greynoise_name", g.Name)
		}
	}
	// Other services' answers, for each service that looked the client up:
	// lookup_<id> is found or not_found, and only a found answer ships its
	// fields (0 and false are answers; an empty string or list is left
	// out). A client none asked ships none of them.
	if len(c.Lookups) > 0 {
		for _, def := range engine.LookupDefs() {
			l, ok := c.Lookups[def.ID]
			if !ok {
				continue
			}
			if !l.Found {
				add(def.Key, "not_found")
				continue
			}
			add(def.Key, "found")
			for _, f := range def.Fields {
				if v, ok := lookupValue(f, l.Values[f.Name]); ok {
					add(f.Key, v)
				}
			}
		}
	}
	add("reputation", c.Penalty)
	add("rate_1m", c.Rate1m)
	add("duration_ms", ev.DurationMS)
	if ev.Node != "" {
		add("node", ev.Node)
	}
	if headers && len(r.Headers) > 0 {
		add("headers", r.Headers)
	}
	rec := &Record{Time: r.Time, Stream: StreamEvents, Level: level, Message: msg, Fields: fs}
	if full {
		if data, err := json.Marshal(ev); err == nil {
			rec.Full = string(data)
		}
	}
	return rec
}

// lookupValue is a field of a lookup's answer as it ships: in its type
// only (an answer is the service's, kept as its definition says), floats
// with a decimal point so a log system maps the field as one, and no empty
// string or list.
func lookupValue(f engine.LookupField, v any) (any, bool) {
	switch x := v.(type) {
	case bool:
		return x, f.Type == "bool"
	case int64:
		return x, f.Type == "int" || f.Type == "count"
	case float64:
		// Beyond a 32-bit float an index that mapped the field as one
		// (Elasticsearch's default for a JSON float) refuses the record.
		if f.Type != "float" || math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) > math.MaxFloat32 {
			return nil, false
		}
		return floatNumber(x), true
	case string:
		return x, f.Type == "string" && x != ""
	case []string:
		return x, f.Type == "list" && f.Items != "int" && len(x) > 0
	case []int64:
		return x, f.Type == "list" && f.Items == "int" && len(x) > 0
	}
	return nil, false
}

// floatNumber writes x as encoding/json does (an exponent below 1e-6 and
// from 1e21), with ".0" if it is whole: a log system that maps a field by
// the first value it sees then maps it as a float, not as an integer that
// later fractions do not fit.
func floatNumber(x float64) json.Number {
	format := byte('f')
	if a := math.Abs(x); a != 0 && (a < 1e-6 || a >= 1e21) {
		format = 'e'
	}
	s := strconv.FormatFloat(x, format, -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return json.Number(s)
}
