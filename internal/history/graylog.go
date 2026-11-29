package history

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// fields are what a search asks Graylog for: what log shipping sends of a
// decision (logship.eventRecord), GELF's full_message holding the whole
// one with include_event.
var fields = []string{"timestamp", "request_id", "client_ip", "method", "scheme", "http_host", "path", "query", "proto",
	"status", "action", "score", "reason", "shadow_action", "shadow_score", "rules", "trusted", "overruled", "ban", "category", "ua_family",
	"bot", "bot_verified", "bot_verifiable", "user_agent", "ja4", "ja4_r", "tls_version", "alpn", "sni", "country", "asn", "backend", "proxy",
	"api", "api_operation", "api_unknown", "mcp_endpoint", "login", "login_failed", "session", "reputation", "rate_1m", "duration_ms", "node", "full_message"}

// Graylog searches Graylog's API (POST /api/search/messages, Graylog 6.x
// and 7) for the decisions tempeh's GELF outputs sent.
type Graylog struct {
	pager
	base    *url.URL
	token   string
	streams []string
	timeout time.Duration
	client  *http.Client
}

func (g *Graylog) Name() string { return "graylog" }

// Search reads up to q.Limit decisions that q.Keep takes, older than the
// cursor, in a few requests to Graylog at most.
func (g *Graylog) Search(ctx context.Context, q Query) (Page, error) { return g.page(ctx, q) }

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

// fetch asks Graylog for one batch: tempeh's decisions up to the cursor's
// time (inclusive, the cursor skips those it has), newest first.
func (g *Graylog) fetch(ctx context.Context, q Query, floor time.Time, c cursor) ([]hit, time.Time, error) {
	query := `app:tempeh AND stream:events`
	if q.Match != "" {
		query += " AND (" + q.Match + ")"
	}
	body, _ := json.Marshal(searchBody{Query: query, Streams: g.streams, Fields: wanted(), From: c.Offset, Size: batch,
		Timerange: map[string]any{"type": "absolute", "from": stamp(floor), "to": stamp(c.Before.Add(time.Millisecond))},
		Sort:      "timestamp", SortOrder: "desc"})
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.base.String()+"/api/search/messages", bytes.NewReader(body))
	if err != nil {
		return nil, floor, err
	}
	req.SetBasicAuth(g.token, "token") // a Graylog access token
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-By", "tempeh")
	data, err := do(g.client, req, "graylog", "the token may not search (a role with search and the stream's read permission)")
	if err != nil {
		return nil, floor, err
	}
	var res struct {
		Schema []struct {
			Field string `json:"field"`
		} `json:"schema"`
		Datarows [][]any `json:"datarows"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, floor, fmt.Errorf("graylog: the answer does not read: %w", err)
	}
	hits := make([]hit, 0, len(res.Datarows))
	for _, dr := range res.Datarows {
		r := row{}
		for i, v := range dr {
			if i < len(res.Schema) {
				r[res.Schema[i].Field] = v
			}
		}
		hits = append(hits, hit{at: r.time("timestamp"), row: r})
	}
	return hits, floor, nil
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

// quote makes a value one phrase of Graylog's query language, so no value
// a filter takes from the dashboard changes the query around it.
func quote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(v) + `"`
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
