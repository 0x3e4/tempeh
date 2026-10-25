package logship

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// lokiBody builds a Loki push request (POST /loki/api/v1/push). Labels are
// low-cardinality only (app, stream, level, the action for events, and the
// configured static labels); everything else stays in the JSON line, where
// LogQL's `| json` extracts it.
func lokiBody(recs []*Record, static map[string]string) []byte {
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	byKey := map[string]*stream{}
	var order []string
	for _, r := range recs {
		labels := maps.Clone(static)
		if labels == nil {
			labels = map[string]string{}
		}
		labels["app"], labels["stream"], labels["level"] = "tempeh", r.Stream, levelName(r.Level)
		if r.Stream == StreamEvents {
			for _, f := range r.Fields {
				if f.Key == "action" {
					labels["action"], _ = f.Value.(string)
				}
			}
		}
		keys := slices.Sorted(maps.Keys(labels))
		var k strings.Builder
		for _, n := range keys {
			k.WriteString(n + "=" + labels[n] + "\x00")
		}
		s, ok := byKey[k.String()]
		if !ok {
			s = &stream{Stream: labels}
			byKey[k.String()] = s
			order = append(order, k.String())
		}
		s.Values = append(s.Values, [2]string{strconv.FormatInt(r.Time.UnixNano(), 10), string(r.appendJSON(nil))})
	}
	body := struct {
		Streams []*stream `json:"streams"`
	}{}
	for _, k := range order {
		body.Streams = append(body.Streams, byKey[k])
	}
	b, _ := json.Marshal(body)
	return b
}
