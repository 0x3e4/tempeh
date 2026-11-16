package history

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/search"
)

// lokiWindow is the time one request to Loki spans at most: Loki refuses a
// range longer than max_query_length (721h by default).
const lokiWindow = 720 * time.Hour

// Loki reads the decisions a loki output sent back from Loki's query API
// (GET /loki/api/v1/query_range), newest first: the streams with app
// tempeh and stream events (and the output's static labels), each line the
// decision's record as JSON.
type Loki struct {
	pager
	base                *url.URL
	user, token, tenant string
	labels              map[string]string
	timeout             time.Duration
	client              *http.Client
}

func (l *Loki) Name() string { return "loki" }

// Search reads up to q.Limit decisions that q.Keep takes, older than the
// cursor, in a few requests to Loki at most.
func (l *Loki) Search(ctx context.Context, q Query) (Page, error) { return l.page(ctx, q) }

// LogQL is the query for the decisions that meet conds: the stream
// selector (with the action, a label the loki output sets), the fields the
// other conditions name read from the line, and a filter per condition. A
// field the output's static labels name too is left to tempeh's filter.
func (l *Loki) LogQL(conds []search.Cond) string {
	labels := map[string]string{"app": `"tempeh"`, "stream": `"events"`}
	for k, v := range l.labels {
		labels[k] = strconv.Quote(v)
	}
	var extract, filters []string
	for _, c := range conds {
		switch {
		case c.Field == "action" && !c.Range && labels["action"] == "":
			if len(c.Values) == 1 {
				labels["action"] = strconv.Quote(c.Values[0])
				continue
			}
			alts := make([]string, len(c.Values))
			for i, v := range c.Values {
				alts[i] = regexp.QuoteMeta(v)
			}
			labels["action~"] = strconv.Quote(strings.Join(alts, "|"))
		case c.Field == "action" || labels[c.Field] != "":
			// A label the stream has: its value need not be the line's.
		default:
			if !slices.Contains(extract, c.Field) {
				extract = append(extract, c.Field)
			}
			filters = append(filters, logqlCond(c))
		}
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	sel := make([]string, len(keys))
	for i, k := range keys {
		if name, ok := strings.CutSuffix(k, "~"); ok {
			sel[i] = name + "=~" + labels[k]
		} else {
			sel[i] = k + "=" + labels[k]
		}
	}
	var b strings.Builder
	b.WriteString("{" + strings.Join(sel, ",") + "}")
	if len(extract) > 0 {
		for i, f := range extract {
			extract[i] = f + "=" + strconv.Quote(f)
		}
		b.WriteString(" | json " + strings.Join(extract, ", ") + ` | __error__=""`)
		for _, f := range filters {
			b.WriteString(" | " + f)
		}
	}
	return b.String()
}

// logqlCond is a condition as a label filter: numbers compared as
// numbers, the rest as the line writes them.
func logqlCond(c search.Cond) string {
	// -0 as 0: Loki reads "-0" as a duration.
	num := func(v float64) string {
		if v == 0 {
			v = 0
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	if c.Range {
		var parts []string
		if !math.IsInf(c.Lo, -1) {
			op := ">"
			if c.IncLo {
				op = ">="
			}
			parts = append(parts, c.Field+op+num(c.Lo))
		}
		if !math.IsInf(c.Hi, 1) {
			op := "<"
			if c.IncHi {
				op = "<="
			}
			parts = append(parts, c.Field+op+num(c.Hi))
		}
		if len(parts) == 0 {
			return c.Field + `!=""`
		}
		return strings.Join(parts, " and ")
	}
	parts := make([]string, 0, len(c.Values))
	for _, v := range c.Values {
		if f, err := strconv.ParseFloat(v, 64); c.Number && err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			parts = append(parts, c.Field+"=="+num(f))
		} else {
			parts = append(parts, c.Field+"="+strconv.Quote(v))
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, " or ") + ")"
}

// fetch asks Loki for one batch: tempeh's decisions up to the cursor's time
// (inclusive: the cursor skips those it has), newest first, at most a
// window of time back.
func (l *Loki) fetch(ctx context.Context, q Query, floor time.Time, c cursor) ([]hit, time.Time, error) {
	from := c.Before.Add(-lokiWindow)
	if from.Before(floor) {
		from = floor
	}
	v := url.Values{
		"query":     {l.LogQL(q.Conds)},
		"start":     {strconv.FormatInt(from.UnixNano(), 10)},
		"end":       {strconv.FormatInt(c.Before.UnixNano()+1, 10)}, // exclusive
		"limit":     {strconv.Itoa(batch)},
		"direction": {"backward"},
	}
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.base.String()+"/loki/api/v1/query_range?"+v.Encode(), nil)
	if err != nil {
		return nil, from, err
	}
	switch {
	case l.user != "":
		req.SetBasicAuth(l.user, l.token)
	case l.token != "":
		req.Header.Set("Authorization", "Bearer "+l.token)
	}
	if l.tenant != "" {
		req.Header.Set("X-Scope-OrgID", l.tenant)
	}
	req.Header.Set("Accept", "application/json")
	data, err := do(l.client, req, "loki", "the credentials may not query (and events.history.tenant must be the loki output's)")
	if err != nil {
		return nil, from, err
	}
	var res struct {
		Data struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Values [][2]string `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, from, fmt.Errorf("loki: the answer does not read: %w", err)
	}
	if res.Data.ResultType != "streams" {
		return nil, from, fmt.Errorf("loki: the answer holds %q, not log lines", res.Data.ResultType)
	}
	var hits []hit
	for _, s := range res.Data.Result {
		for _, v := range s.Values {
			ns, err := strconv.ParseInt(v[0], 10, 64)
			if err != nil {
				continue
			}
			// A line that does not read (cut at Loki's max_line_size, or
			// another app's) moves the cursor too, by a key of its own: left
			// out, a full batch would look like the window's last.
			r := row{}
			if json.Unmarshal([]byte(v[1]), &r) != nil {
				r = row{}
			}
			h := fnv.New64a()
			h.Write([]byte(v[1]))
			hits = append(hits, hit{at: time.Unix(0, ns).UTC(), key: "l" + strconv.FormatUint(h.Sum64(), 36), row: r})
		}
	}
	// Each stream comes newest first: newest first across them.
	slices.SortStableFunc(hits, func(a, b hit) int { return b.at.Compare(a.at) })
	return hits, from, nil
}
