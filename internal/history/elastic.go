package history

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/search"
)

// Elastic searches an OpenSearch or Elasticsearch index (POST
// /{index}/_search) for the decisions tempeh's JSON lines (or GELF) outputs
// sent there, through Vector, Logstash, Fluent Bit, Data Prepper or
// Graylog: the documents with stream events, newest first by the time
// field.
type Elastic struct {
	pager
	name, index, timeField string
	base                   *url.URL
	user, token            string
	timeout                time.Duration
	client                 *http.Client
}

func (e *Elastic) Name() string { return e.name }

// Search reads up to q.Limit decisions that q.Keep takes, older than the
// cursor, in a few requests at most.
func (e *Elastic) Search(ctx context.Context, q Query) (Page, error) { return e.page(ctx, q) }

// Body is the search for one batch: the decisions between floor and before
// (both in, to the millisecond) that meet conds, newest first, from offset
// on.
func (e *Elastic) Body(conds []search.Cond, floor, before time.Time, offset int) map[string]any {
	ceil := before.UnixMilli()
	if before.Sub(time.UnixMilli(ceil)) > 0 {
		ceil++ // a date field holds milliseconds: the one before is in
	}
	filter := []any{
		map[string]any{"range": map[string]any{e.timeField: map[string]any{
			"gte": floor.UnixMilli(), "lte": ceil, "format": "epoch_millis"}}},
		match("stream", "events"),
	}
	for _, c := range conds {
		filter = append(filter, esCond(c))
	}
	source := slices.Clone(fields)
	for _, f := range []string{"time", e.timeField} {
		if !slices.Contains(source, f) {
			source = append(source, f)
		}
	}
	return map[string]any{
		"size": batch, "from": offset, "track_total_hits": false, "_source": source,
		// In nanoseconds, a date field's and a date_nanos field's alike.
		"sort":  []any{map[string]any{e.timeField: map[string]any{"order": "desc", "numeric_type": "date_nanos", "unmapped_type": "date"}}},
		"query": map[string]any{"bool": map[string]any{"filter": filter}},
	}
}

// match finds a value as the index maps the field: exactly in a keyword,
// number, boolean or ip field, and every word of it in a text field, which
// finds the value and maybe more. Lenient: a value the field cannot hold
// (no address in an ip field) finds nothing rather than failing.
func match(field, v string) map[string]any {
	return map[string]any{"match": map[string]any{field: map[string]any{"query": v, "operator": "and", "lenient": true}}}
}

func esCond(c search.Cond) any {
	if c.Range {
		r := map[string]any{}
		lo, hi := "gt", "lt"
		if c.IncLo {
			lo = "gte"
		}
		if c.IncHi {
			hi = "lte"
		}
		if !math.IsInf(c.Lo, -1) {
			r[lo] = c.Lo
		}
		if !math.IsInf(c.Hi, 1) {
			r[hi] = c.Hi
		}
		if len(r) == 0 {
			return map[string]any{"exists": map[string]any{"field": c.Field}}
		}
		return map[string]any{"range": map[string]any{c.Field: r}}
	}
	if len(c.Values) == 1 {
		return match(c.Field, c.Values[0])
	}
	alts := make([]any, len(c.Values))
	for i, v := range c.Values {
		alts[i] = match(c.Field, v)
	}
	return map[string]any{"bool": map[string]any{"should": alts, "minimum_should_match": 1}}
}

// fetch asks the index for one batch: tempeh's decisions up to the
// cursor's time (inclusive: the cursor skips those it has), newest first.
func (e *Elastic) fetch(ctx context.Context, q Query, floor time.Time, c cursor) ([]hit, time.Time, error) {
	body, err := json.Marshal(e.Body(q.Conds, floor, c.Before, c.Offset))
	if err != nil {
		return nil, floor, fmt.Errorf("%s: %w", e.name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	u := e.base.String() + "/" + url.PathEscape(e.index) + "/_search?ignore_unavailable=true&allow_no_indices=true" +
		"&preference=tempeh-history" // the same shard copies each time: decisions of one moment keep their order
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, floor, err
	}
	switch {
	case e.user != "":
		req.SetBasicAuth(e.user, e.token)
	case e.token != "" && e.name == "elasticsearch":
		req.Header.Set("Authorization", "ApiKey "+e.token)
	case e.token != "":
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	data, err := do(e.client, req, e.name, "the credentials may not read the index (the read privilege on events.history.index)")
	if err != nil {
		return nil, floor, err
	}
	var res struct {
		TimedOut bool `json:"timed_out"`
		Shards   struct {
			Total, Failed int
			Failures      []struct {
				Reason struct {
					Reason string `json:"reason"`
				} `json:"reason"`
			} `json:"failures"`
		} `json:"_shards"`
		Hits struct {
			Hits []struct {
				ID     string         `json:"_id"`
				Source map[string]any `json:"_source"`
				Sort   []json.Number  `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&res); err != nil {
		return nil, floor, fmt.Errorf("%s: the answer does not read: %w", e.name, err)
	}
	// What failed shards held would be missing, and the cursor would move
	// past it.
	switch {
	case res.TimedOut:
		return nil, floor, fmt.Errorf("%s: the search timed out", e.name)
	case res.Shards.Failed > 0:
		why := ""
		if len(res.Shards.Failures) > 0 {
			why = ": " + clip(res.Shards.Failures[0].Reason.Reason, 200)
		}
		return nil, floor, fmt.Errorf("%s: %d of %d shards failed%s", e.name, res.Shards.Failed, res.Shards.Total, why)
	}
	hits := make([]hit, 0, len(res.Hits.Hits))
	for _, h := range res.Hits.Hits {
		var at time.Time
		if len(h.Sort) > 0 {
			if ns, err := strconv.ParseInt(h.Sort[0].String(), 10, 64); err == nil && ns > 0 {
				at = time.Unix(0, ns).UTC()
			}
		}
		hits = append(hits, hit{at: at, key: "d" + h.ID, row: row(h.Source)})
	}
	return hits, floor, nil
}
