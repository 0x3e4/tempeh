// Package history reads decisions older than the event log's ring back from
// the log system log shipping sends them to (events.history). tempeh keeps
// none of them: a search runs when someone pages past the ring.
package history

import (
	"bytes"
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
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// Source is where older decisions come from.
type Source interface {
	// Name says which ("graylog").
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
	// Exact are fields Graylog can match itself (as log shipping names
	// them: action, client_ip, status); Keep is the whole filter, applied
	// to every decision read back.
	Exact map[string]string
	Keep  func(*events.Event) bool
}

// Page is what a search found, newest first, and where the next starts.
type Page struct {
	Events []events.Event `json:"events"`
	Cursor string         `json:"cursor,omitempty"` // "" when there is nothing older
}

// cursor is where a search goes on: before a time, with the ids at that
// time already read, or at an offset when one millisecond held a whole
// batch.
type cursor struct {
	Before time.Time `json:"t"`
	Skip   []string  `json:"s,omitempty"`
	Offset int       `json:"o,omitempty"`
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
	batch       = 200  // decisions per request to Graylog
	maxBatches  = 5    // requests per page at most
	maxSkip     = 1000 // ids at one moment a cursor carries
	maxResponse = 32 << 20
)

// fields are what a search asks Graylog for: what log shipping sends of a
// decision (logship.eventRecord), GELF's full_message holding the whole
// one with include_event.
var fields = []string{"timestamp", "request_id", "client_ip", "method", "scheme", "http_host", "path", "query", "proto",
	"status", "action", "score", "reason", "shadow_action", "shadow_score", "rules", "ban", "category", "ua_family",
	"bot", "bot_verified", "bot_verifiable", "user_agent", "ja4", "tls_version", "sni", "country", "asn", "backend",
	"api", "api_operation", "api_unknown", "mcp_endpoint", "reputation", "rate_1m", "duration_ms", "node", "full_message"}

// Graylog searches Graylog's API (POST /api/search/messages, Graylog 6.x
// and 7) for the decisions tempeh's GELF outputs sent.
type Graylog struct {
	base    *url.URL
	token   string
	streams []string
	maxAge  time.Duration
	timeout time.Duration
	client  *http.Client
	now     func() time.Time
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
	token, err := secret(o.Token)
	if err != nil {
		return nil, fmt.Errorf("events.history.token: %w", err)
	}
	tc, err := tlsConfig(o.TLSVerify, o.CAFile)
	if err != nil {
		return nil, fmt.Errorf("events.history: %w", err)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy, t.TLSClientConfig, t.MaxIdleConnsPerHost = nil, tc, 2
	return &Graylog{base: base, token: token, streams: o.Streams, maxAge: o.MaxAge, timeout: o.Timeout, now: time.Now,
		client: &http.Client{Transport: t, Timeout: o.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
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

// tlsConfig checks Graylog's certificate as upstream_tls_verify does an
// upstream's: fully, without its dates, or not at all (a self-signed one
// on an internal network, https://graylog in a compose project).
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
				return errors.New("Graylog sent no certificate")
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

func (g *Graylog) Name() string { return "graylog" }

// Search reads up to q.Limit decisions that q.Keep takes, older than the
// cursor, in a few requests to Graylog at most.
func (g *Graylog) Search(ctx context.Context, q Query) (Page, error) {
	c := cursor{Before: q.Before, Skip: q.Skip}
	if q.Cursor != "" {
		var err error
		if c, err = decodeCursor(q.Cursor); err != nil {
			return Page{}, err
		}
	}
	if c.Before.IsZero() {
		c.Before = g.now()
	}
	limit := min(max(q.Limit, 1), 500)
	floor := g.now().Add(-g.maxAge)
	var out []events.Event
	for range maxBatches {
		if !c.Before.After(floor) {
			return Page{Events: out}, nil // as far back as max_age
		}
		rows, err := g.fetch(ctx, q.Exact, floor, c)
		if err != nil {
			return Page{Events: out}, err
		}
		skip := map[string]bool{}
		for _, id := range c.Skip {
			skip[id] = true
		}
		consumed := 0
		for i, row := range rows {
			ev := row.event(g)
			id, t := ev.Request.ID, ev.Request.Time
			if skip[id] || id == "" || t.After(c.Before) {
				continue // read already, or newer: the range reaches a millisecond past the cursor
			}
			// The cursor moves past each decision read, kept or not, so
			// the next page starts right after it.
			consumed++
			if t.Before(c.Before) {
				c = cursor{Before: t, Skip: []string{id}}
			} else if len(c.Skip) < maxSkip {
				c.Skip = append(c.Skip, id)
			}
			skip[id] = true
			if q.Keep != nil && !q.Keep(&ev) {
				continue
			}
			out = append(out, ev)
			if len(out) == limit {
				if i == len(rows)-1 && len(rows) < batch {
					return Page{Events: out}, nil // that was the oldest
				}
				return Page{Events: out, Cursor: c.encode()}, nil
			}
		}
		switch {
		case len(rows) < batch:
			return Page{Events: out}, nil // nothing older
		case consumed == 0:
			c.Offset += len(rows) // one millisecond held more than the cursor can skip
		}
	}
	return Page{Events: out, Cursor: c.encode()}, nil
}

type searchBody struct {
	Query     string         `json:"query"`
	Streams   []string       `json:"streams,omitempty"`
	Fields    []string       `json:"fields"`
	From      int            `json:"from"`
	Size      int            `json:"size"`
	Timerange map[string]any `json:"timerange"`
	Sort      string         `json:"sort"`
	SortOrder string         `json:"sort_order"`
}

type row map[string]any

// fetch asks Graylog for one batch: tempeh's decisions up to the cursor's
// time (inclusive, the cursor skips those it has), newest first.
func (g *Graylog) fetch(ctx context.Context, exact map[string]string, floor time.Time, c cursor) ([]row, error) {
	query := `app:tempeh AND stream:events`
	for _, k := range []string{"action", "client_ip", "status"} {
		if v, ok := exact[k]; ok && v != "" {
			query += " AND " + k + ":" + quote(v)
		}
	}
	body, _ := json.Marshal(searchBody{Query: query, Streams: g.streams, Fields: fields, From: c.Offset, Size: batch,
		Timerange: map[string]any{"type": "absolute", "from": stamp(floor), "to": stamp(c.Before.Add(time.Millisecond))},
		Sort:      "timestamp", SortOrder: "desc"})
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.base.String()+"/api/search/messages", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(g.token, "token") // a Graylog access token
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-By", "tempeh")
	resp, err := g.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // no URL: it is in the status, and it is the config's anyway
		}
		if strings.Contains(err.Error(), "server gave HTTP response to HTTPS client") {
			return nil, fmt.Errorf("graylog: %w (events.history.url should start with http://)", err)
		}
		return nil, fmt.Errorf("graylog: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("graylog: %w", err)
	case len(data) > maxResponse:
		return nil, errors.New("graylog: answer too large")
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("graylog: %d: the token may not search (a role with search and the stream's read permission)", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("graylog: %d %s", resp.StatusCode, clip(string(data), 200))
	}
	var res struct {
		Schema []struct {
			Field string `json:"field"`
		} `json:"schema"`
		Datarows [][]any `json:"datarows"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("graylog: the answer does not read: %w", err)
	}
	rows := make([]row, 0, len(res.Datarows))
	for _, dr := range res.Datarows {
		r := row{}
		for i, v := range dr {
			if i < len(res.Schema) {
				r[res.Schema[i].Field] = v
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// quote makes a value one phrase of Graylog's query language, so no value
// a filter takes from the dashboard changes the query around it.
func quote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(v) + `"`
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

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

// event is a decision as Graylog has it: the whole one from full_message
// (include_event), else what the fields say, marked partial.
func (r row) event(g *Graylog) events.Event {
	var ev events.Event
	if full := r.str("full_message"); full != "" && json.Unmarshal([]byte(full), &ev) == nil && ev.Request.ID != "" {
		ev.History, ev.Link = "graylog", g.link(ev.Request.ID, ev.Request.Time)
		return ev
	}
	ev = events.Event{History: "graylog", Partial: true, Node: r.str("node"), DurationMS: r.num("duration_ms"), Ban: r.str("ban")}
	q := &ev.Request
	q.ID, q.Time = r.str("request_id"), r.time("timestamp")
	q.ClientIP, q.Method, q.Scheme, q.Host = r.str("client_ip"), r.str("method"), r.str("scheme"), r.str("http_host")
	q.Path, q.Query, q.Proto, q.Status = r.str("path"), r.str("query"), r.str("proto"), int(r.num("status"))
	q.Backend = r.str("backend")
	if ua := r.str("user_agent"); ua != "" {
		q.Headers = map[string]string{"user-agent": ua}
	}
	q.TLS.JA4, q.TLS.Version, q.TLS.SNI = r.str("ja4"), r.str("tls_version"), r.str("sni")
	q.TLS.Present = q.TLS.JA4 != ""
	cl := &q.Client
	cl.Category, cl.UAFamily, cl.Bot = r.str("category"), r.str("ua_family"), r.str("bot")
	cl.BotVerified, cl.Verifiable = r.str("bot_verified") == "true", r.str("bot_verifiable") == "true"
	cl.Country, cl.ASN = r.str("country"), uint32(r.num("asn"))
	cl.Penalty, cl.Rate1m = r.num("reputation"), int(r.num("rate_1m"))
	q.API.Name, q.API.Operation, q.API.Unknown = r.str("api"), r.str("api_operation"), r.str("api_unknown")
	q.MCP.Endpoint = r.str("mcp_endpoint")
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
	ev.Link = g.link(q.ID, q.Time)
	return ev
}

// link opens the decision in Graylog's search.
func (g *Graylog) link(id string, at time.Time) string {
	if id == "" {
		return ""
	}
	v := url.Values{"q": {"request_id:" + quote(id)}, "rangetype": {"absolute"},
		"from": {stamp(at.Add(-time.Minute))}, "to": {stamp(at.Add(time.Minute))}}
	return g.base.String() + "/search?" + v.Encode()
}

func (r row) str(k string) string {
	switch v := r[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (r row) num(k string) float64 {
	switch v := r[k].(type) {
	case float64:
		return v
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
