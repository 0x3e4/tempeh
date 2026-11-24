package learn

import (
	"fmt"
	"strconv"
	"time"
)

// metricWords say what a metric counts, for alerts and the log; the
// dashboard has its own words, in the viewer's language.
var metricWords = map[string]string{
	Requests:      "requests",
	Errors4xx:     "client errors (4xx)",
	Errors5xx:     "server errors (5xx)",
	Blocked:       "blocked requests",
	Clients:       "clients",
	NovelCountry:  "requests from countries its visitors never came from",
	NovelNetwork:  "requests from networks its visitors never came from",
	NovelJA4:      "requests with TLS fingerprints its visitors never had",
	NovelUAFamily: "requests with User-Agents its visitors never had",
}

// Where names the series: "shop.example.com /login", "shop.example.com",
// "every host".
func (a *Anomaly) Where() string {
	w := a.Host
	if w == "" {
		w = "every host"
	}
	if a.Route != "" {
		w += " " + a.Route
	}
	return w
}

// Summary is the anomaly in a line: "shop.example.com /login: 312 requests
// a minute, normally 20 at this hour".
func (a *Anomaly) Summary() string {
	what := metricWords[a.Metric]
	if a.Kind == Drop {
		return fmt.Sprintf("%s: %s fell to %s a minute, normally %s at this hour", a.Where(), what, num(a.Value), num(a.Normal))
	}
	return fmt.Sprintf("%s: %s %s a minute, normally %s at this hour", a.Where(), num(a.Value), what, num(a.Normal))
}

// Lines are what an alert says of it.
func (a *Anomaly) Lines() []string {
	if !a.End.IsZero() {
		peak := "peak"
		if a.Kind == Drop {
			peak = "lowest"
		}
		return []string{a.Where() + ": " + metricWords[a.Metric] + " back to normal",
			fmt.Sprintf("lasted %s, %s %s a minute, normally %s", a.End.Sub(a.Start).Round(time.Minute), peak, num(a.Peak), num(a.Normal))}
	}
	return []string{a.Summary(),
		fmt.Sprintf("since %s UTC, the normal learned from %d days", a.Start.UTC().Format("15:04"), a.Days)}
}

// num is a per-minute figure: whole from 10 on, else one decimal.
func num(v float64) string {
	if v >= 10 {
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}
