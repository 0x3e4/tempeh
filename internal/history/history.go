// Package history reads decisions older than the event log's ring back from
// the log system log shipping sends them to (events.history): Graylog,
// Loki, OpenSearch or Elasticsearch. tempeh keeps none of them: a search
// runs when someone pages past the ring.
package history

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/lookup"
	"github.com/0x3e4/tempeh/internal/search"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// Source is where older decisions come from.
type Source interface {
	// Name says which ("graylog", "loki", "opensearch", "elasticsearch").
	Name() string
	// Search pages back from a cursor ("" for the first page, older than
	// the ring's oldest decision, before).
	Search(ctx context.Context, q Query) (Page, error)
}

// Query is one page of a search.
type Query struct {
	// Before is where the first page starts: decisions older than it
	// (the ring's oldest); Skip the ids of those at exactly that time
	// already shown. Cursor, when set, continues a search instead.
	Before time.Time
	Skip   []string
	Cursor string
	Limit  int
	// Conds narrow the search in Loki, OpenSearch and Elasticsearch, as
	// search.Query.Musts says them: every decision Keep takes meets them
	// all.
	Conds []search.Cond
	// Match narrows the search in Graylog's query syntax (package search
	// renders it from a query): it finds every decision Keep takes, and
	// maybe more.
	Match string
	// Keep is the whole filter, applied to every decision read back.
	Keep func(*events.Event) bool
	// From and Until are the time every decision Keep takes is in (from
	// inclusive, until exclusive, a zero end open): the search asks the
	// log system for no time outside it, but for both ends, which Keep
	// must leave out by the decision's own time.
	From, Until time.Time
}

// Page is what a search found, newest first, and where the next starts.
type Page struct {
	Events []events.Event `json:"events"`
	Cursor string         `json:"cursor,omitempty"` // "" when there is nothing older
}

// cursor is where a search goes on: before a time (as the log system sorts
// the decisions), with the records at that time already read (by key),
// and, where the log system skips the first of an answer, past how many of
// them when a batch was all of that time. Top is where the ring begins: a
// decision of its own time after it is in the ring, shown there already.
type cursor struct {
	Before time.Time `json:"t"`
	Skip   []string  `json:"s,omitempty"`
	Offset int       `json:"o,omitempty"`
	Top    time.Time `json:"top,omitzero"`
}

func (c cursor) encode() string {
	data, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCursor(s string) (cursor, error) {
	var c cursor
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil && len(data) <= 64<<10 {
		err = json.Unmarshal(data, &c)
	}
	if err != nil || c.Before.IsZero() || c.Offset < 0 || len(c.Skip) > maxSkip {
		return cursor{}, errors.New("invalid cursor")
	}
	return c, nil
}

const (
	batch       = 200  // decisions per request to the log system
	maxBatches  = 5    // requests per page at most
	maxSkip     = 1000 // ids at one moment a cursor carries
	maxResponse = 32 << 20
)

// hit is a record as a log system returned it, and the time it sorts it
// by: the cursor moves by that time, which the next request's range is in.
// key tells it from the others at that time ("": the decision's id): a
// record the log system holds that is no decision of tempeh's (a line
// that does not read) moves the cursor too.
type hit struct {
	at  time.Time
	key string
	row row
}

// fetchFunc reads one batch of q: the decisions from floor up to c.Before
// (inclusive: the cursor skips those it has read), newest first, and from
// where it searched: floor, or later when a source searches a window of
// time at a time.
type fetchFunc func(ctx context.Context, q Query, floor time.Time, c cursor) (hits []hit, from time.Time, err error)

// pager pages back through a log system.
type pager struct {
	now    func() time.Time
	maxAge time.Duration
	// offsets: the log system skips the first Offset decisions of a
	// request; without it a cursor moves past a moment holding more than a
	// batch.
	offsets bool
	fetch   fetchFunc
	event   func(row) events.Event
}

// page reads up to q.Limit decisions that q.Keep takes, older than the
// cursor, in a few requests at most.
func (p *pager) page(ctx context.Context, q Query) (Page, error) {
	c := cursor{Before: q.Before, Skip: q.Skip, Top: q.Before}
	if q.Cursor != "" {
		var err error
		if c, err = decodeCursor(q.Cursor); err != nil {
			return Page{}, err
		}
	}
	if c.Before.IsZero() {
		c.Before = p.now()
	}
	limit := min(max(q.Limit, 1), 500)
	floor := p.now().Add(-p.maxAge)
	if q.From.After(floor) {
		floor = q.From.Add(-time.Nanosecond) // the floor itself is out: From is in
	}
	if !q.Until.IsZero() && q.Until.Before(c.Before) {
		// Searches reach the cursor's time inclusive, the window's end not;
		// a log system may round a decision's time up to its end (Graylog to
		// the millisecond), so the end is read too and Keep, which takes
		// the window by the decision's own time, decides.
		c = cursor{Before: q.Until, Top: c.Top}
	}
	var out []events.Event
	for range maxBatches {
		if !c.Before.After(floor) {
			return Page{Events: out}, nil // as far back as max_age
		}
		hits, from, err := p.fetch(ctx, q, floor, c)
		if err != nil {
			return Page{Events: out}, err
		}
		last := len(hits) < batch && !from.After(floor) // nothing older than this batch
		skip := map[string]bool{}
		for _, id := range c.Skip {
			skip[id] = true
		}
		consumed, before := 0, c.Before
		for i, h := range hits {
			ev := p.event(h.row)
			if ev.Request.Time.IsZero() {
				ev.Request.Time = h.at // in a field of the log system's own (a Graylog index's timestamp)
			}
			key, t := h.key, h.at
			if key == "" {
				key = ev.Request.ID
			}
			if key == "" || skip[key] || skip[ev.Request.ID] || t.IsZero() || t.After(c.Before) {
				continue // read already, or newer: a range reaches a little past the cursor
			}
			// The cursor moves past each record read, kept or not, so the
			// next page starts right after it.
			consumed++
			if t.Before(c.Before) {
				c = cursor{Before: t, Skip: []string{key}, Top: c.Top}
			} else if len(c.Skip) < maxSkip {
				c.Skip = append(c.Skip, key)
			}
			skip[key] = true
			if ev.Request.ID == "" {
				continue // no decision: a line of something else, or one that does not read
			}
			if !c.Top.IsZero() && !ev.Request.Time.Before(c.Top) {
				continue // the ring's: a log system's time may be coarser than its own
			}
			if q.Keep != nil && !q.Keep(&ev) {
				continue
			}
			out = append(out, ev)
			if len(out) == limit {
				if i == len(hits)-1 && last {
					return Page{Events: out}, nil // that was the oldest
				}
				if p.offsets && c.Before.Equal(before) {
					c.Offset += i + 1 // past what this batch read of the moment
				}
				return Page{Events: out, Cursor: c.encode()}, nil
			}
		}
		switch {
		case last:
			return Page{Events: out}, nil
		case len(hits) < batch:
			// Nothing more in the window searched: the one before it next.
			c = cursor{Before: from.Add(-time.Nanosecond), Top: c.Top}
		case c.Before.Equal(before) && p.offsets:
			// The whole batch was of the cursor's moment: the next asks past
			// it, also once the moment holds more than the cursor can skip.
			c.Offset += len(hits)
		case consumed == 0:
			c = cursor{Before: c.Before.Add(-time.Nanosecond), Top: c.Top}
		}
	}
	return Page{Events: out, Cursor: c.encode()}, nil
}

// New makes the source o names: nil for none.
func New(o events.HistoryOptions) (Source, error) {
	if o.From == "" {
		return nil, nil
	}
	base, err := url.Parse(strings.TrimSuffix(o.URL, "/"))
	if err != nil {
		return nil, err
	}
	var token string
	if o.Token != "" || o.From == "graylog" {
		if token, err = secret(o.Token); err != nil {
			return nil, fmt.Errorf("events.history.token: %w", err)
		}
	}
	tc, err := tlsConfig(o.TLSVerify, o.CAFile)
	if err != nil {
		return nil, fmt.Errorf("events.history: %w", err)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy, t.TLSClientConfig, t.MaxIdleConnsPerHost = nil, tlslink.Config(tlslink.History, "", tc), 2
	client := &http.Client{Transport: t, Timeout: o.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	switch o.From {
	case "graylog":
		g := &Graylog{base: base, token: token, streams: o.Streams, timeout: o.Timeout, client: client}
		g.pager = pager{now: time.Now, maxAge: o.MaxAge, offsets: true, fetch: g.fetch,
			event: func(r row) events.Event { return r.event("graylog", "timestamp", g.link) }}
		return g, nil
	case "loki":
		l := &Loki{base: base, user: o.User, token: token, tenant: o.Tenant, labels: o.Labels, timeout: o.Timeout, client: client}
		l.pager = pager{now: time.Now, maxAge: o.MaxAge, fetch: l.fetch,
			event: func(r row) events.Event { return r.event("loki", "time", nil) }}
		return l, nil
	case "opensearch", "elasticsearch":
		tf := o.TimeField
		if tf == "" {
			tf = "@timestamp"
		}
		s := &Elastic{name: o.From, base: base, user: o.User, token: token, index: o.Index, timeField: tf,
			timeout: o.Timeout, client: client}
		s.pager = pager{now: time.Now, maxAge: o.MaxAge, offsets: true, fetch: s.fetch,
			event: func(r row) events.Event { return r.event(o.From, "time", nil) }}
		return s, nil
	}
	return nil, fmt.Errorf("events.history.from: %q is no log system tempeh reads back", o.From)
}

// secret reads env:NAME or file:/path.
func secret(ref string) (string, error) {
	var v string
	switch {
	case strings.HasPrefix(ref, "env:"):
		v = os.Getenv(strings.TrimPrefix(ref, "env:"))
	case strings.HasPrefix(ref, "file:"):
		data, err := os.ReadFile(strings.TrimPrefix(ref, "file:"))
		if err != nil {
			return "", err
		}
		v = string(data)
	}
	if v = strings.TrimSpace(v); v == "" {
		return "", fmt.Errorf("%s is empty", strings.SplitN(ref, ":", 2)[0]+":…")
	}
	return v, nil
}

// tlsConfig checks the log system's certificate as upstream_tls_verify
// does an upstream's: fully, without its dates, or not at all (a
// self-signed one on an internal network, https://graylog in a compose
// project).
func tlsConfig(verify, caFile string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		c.RootCAs = pool
	}
	switch verify {
	case config.TLSVerifyOff:
		c.InsecureSkipVerify = true
	case config.TLSVerifyIgnoreExpiry:
		roots := c.RootCAs
		c.InsecureSkipVerify = true // VerifyConnection checks instead
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the log system sent no certificate")
			}
			opts := x509.VerifyOptions{Roots: roots, DNSName: cs.ServerName, Intermediates: x509.NewCertPool(), CurrentTime: time.Now()}
			for i, cert := range cs.PeerCertificates {
				if i > 0 {
					opts.Intermediates.AddCert(cert)
				}
				if opts.CurrentTime.After(cert.NotAfter) {
					opts.CurrentTime = cert.NotAfter
				}
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		}
	}
	return c, nil
}

// do sends a request to the log system and reads its answer, with errors
// that say what to look at; denied says what the credentials need.
func do(client *http.Client, req *http.Request, name, denied string) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // no URL: it is the config's anyway
		}
		if strings.Contains(err.Error(), "server gave HTTP response to HTTPS client") {
			return nil, fmt.Errorf("%s: %w (events.history.url should start with http://)", name, err)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s: %w", name, err)
	case len(data) > maxResponse:
		return nil, fmt.Errorf("%s: answer too large", name)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("%s: %d: %s", name, resp.StatusCode, denied)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: %d %s", name, resp.StatusCode, clip(string(data), 200))
	}
	return data, nil
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// row is one decision as a log system holds it: what log shipping sent
// (logship.eventRecord), by field.
type row map[string]any

// event is a decision as a log system has it: the whole one from
// full_message (a GELF output's include_event), else what the fields say,
// marked partial. source names the log system, at is the field with the
// time, and link opens the decision there (nil: none).
func (r row) event(source, at string, link func(id string, t time.Time) string) events.Event {
	if link == nil {
		link = func(string, time.Time) string { return "" }
	}
	var ev events.Event
	if full := r.str("full_message"); full != "" && json.Unmarshal([]byte(full), &ev) == nil && ev.Request.ID != "" {
		normalizeLookups(&ev.Request.Client)
		ev.History, ev.Link = source, link(ev.Request.ID, ev.Request.Time)
		return ev
	}
	ev = events.Event{History: source, Partial: true, Node: r.str("node"), DurationMS: r.num("duration_ms"), Ban: r.str("ban")}
	q := &ev.Request
	q.ID, q.Time = r.str("request_id"), r.time(at)
	q.ClientIP, q.Method, q.Scheme, q.Host = r.str("client_ip"), r.str("method"), r.str("scheme"), r.str("http_host")
	q.Path, q.Query, q.Proto, q.Status = r.str("path"), r.str("query"), r.str("proto"), int(r.num("status"))
	q.Backend = r.str("backend")
	q.Proxy = r.str("proxy")
	if ua := r.str("user_agent"); ua != "" {
		q.Headers = map[string]string{"user-agent": ua}
	}
	q.TLS.JA4, q.TLS.Version, q.TLS.SNI = r.str("ja4"), r.str("tls_version"), r.str("sni")
	q.TLS.ALPN = r.str("alpn")
	if _, ok := fingerprint.ParseJA4R(r.str("ja4_r")); ok { // from the log system: kept only as it would come off the wire
		q.TLS.JA4R = r.str("ja4_r")
	}
	q.TLS.Present = q.TLS.JA4 != ""
	cl := &q.Client
	cl.Category, cl.UAFamily, cl.Bot = r.str("category"), r.str("ua_family"), r.str("bot")
	cl.BotVerified, cl.Verifiable = r.str("bot_verified") == "true", r.str("bot_verifiable") == "true"
	cl.Country, cl.ASN = r.str("country"), uint32(r.num("asn"))
	cl.Lookups = r.lookups()
	cl.Penalty, cl.Rate1m = r.num("reputation"), int(r.num("rate_1m"))
	q.API.Name, q.API.Operation, q.API.Unknown = r.str("api"), r.str("api_operation"), r.str("api_unknown")
	q.MCP.Endpoint = r.str("mcp_endpoint")
	if ep := r.str("login"); ep != "" {
		q.Login.Attempt, q.Login.Endpoint, q.Login.Failed = true, ep, r.str("login_failed") == "true"
	}
	q.Session.ID = r.str("session")
	d := &ev.Decision
	d.Action, d.Score, d.Reason = engine.Action(r.str("action")), int(r.num("score")), r.str("reason")
	d.ShadowAction, d.ShadowScore = engine.Action(r.str("shadow_action")), int(r.num("shadow_score"))
	if d.ShadowAction == "" {
		d.ShadowAction, d.ShadowScore = d.Action, d.Score
	}
	for _, id := range strings.Split(r.str("rules"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			d.Matches = append(d.Matches, engine.Match{Rule: id})
		}
	}
	for _, id := range strings.Split(r.str("overruled"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			d.Matches = append(d.Matches, engine.Match{Rule: id, Overruled: true})
		}
	}
	d.Trusted = r.str("trusted")
	ev.Link = link(q.ID, q.Time)
	return ev
}

func (r row) str(k string) string {
	switch v := r[k].(type) {
	case []any: // a list, as JSON lines write rules
		parts := make([]string, 0, len(v))
		for _, x := range v {
			parts = append(parts, fmt.Sprint(x))
		}
		return strings.Join(parts, ",")
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (r row) num(k string) float64 {
	switch v := r[k].(type) {
	case float64:
		return v
	case json.Number:
		f, _ := v.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(v, 64)
		return f
	}
	return 0
}

func (r row) time(k string) time.Time {
	s := r.str(k)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000Z", "2006-01-02 15:04:05.000"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// wanted are the fields a search asks a log system for: what log shipping
// always sends, and the lookups' of the definitions in effect.
func wanted() []string {
	out := slices.Clone(fields)
	for _, d := range engine.LookupDefs() {
		out = append(out, d.Key)
		for _, f := range d.Fields {
			out = append(out, f.Key)
		}
	}
	return out
}

// lookups is what the services said, as the record's lookup_ fields have
// it: for each service of the definitions in effect whose marker is there,
// its fields in their types, cleaned and cut as the definition says
// (whatever wrote the record); a field it lacks, or holds in another type,
// is left out (lookup.Present).
func (r row) lookups() map[string]engine.Looked {
	var out map[string]engine.Looked
	for _, d := range engine.LookupDefs() {
		var l engine.Looked
		switch r.str(d.Key) {
		case "found":
			vals := make(map[string]any, len(d.Fields))
			for _, f := range d.Fields {
				if v, ok := r[f.Key]; ok {
					vals[f.Name] = v
				}
			}
			l = engine.Looked{Found: true, Values: lookup.Present(d.Fields, vals)}
		case "not_found":
			l = engine.Looked{Values: map[string]any{}}
		default:
			continue
		}
		if out == nil {
			out = map[string]engine.Looked{}
		}
		out[d.ID] = l
	}
	return out
}

// normalizeLookups holds a whole decision read back from a log record to
// what the definitions in effect say: their services only, each field in
// its type and limits. A record is what its writer made it; the dashboard
// and the MCP show it.
func normalizeLookups(c *engine.ClientInfo) {
	if len(c.Lookups) == 0 {
		return
	}
	defs := map[string]engine.LookupDef{}
	for _, d := range engine.LookupDefs() {
		defs[d.ID] = d
	}
	out := map[string]engine.Looked{}
	for id, l := range c.Lookups {
		if d, ok := defs[id]; ok {
			out[id] = engine.Looked{Found: l.Found, Values: lookup.Present(d.Fields, l.Values)}
		}
	}
	c.Lookups = out
	if len(out) == 0 {
		c.Lookups = nil
	}
}
