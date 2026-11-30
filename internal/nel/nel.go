// Package nel takes the reports of Network Error Logging (W3C NEL): a
// browser that has a site's policy tells it what failed on the way there,
// what tempeh never saw itself, such as a name that did not resolve, a
// TLS error, a connection reset or a timeout. It sends them later, when
// it can reach the site again.
//
// A report is the browser's word, and anyone can send one: reports are
// checked, bounded, counted and shown, never acted on (no score, no ban).
package nel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Path is where browsers send the reports: tempeh's own, never forwarded.
const Path = "/.tempeh/reports"

// Group names the reporting group of tempeh's policy in Report-To.
const Group = "tempeh-nel"

const (
	// MaxBody bounds one POST of reports.
	MaxBody = 64 << 10
	// DefaultMaxAge is how long a browser keeps the policy.
	DefaultMaxAge = 7 * 24 * time.Hour
	// Window is how far back the summary counts.
	Window = 24 * time.Hour

	maxReports = 50                  // in one POST; a browser batches a few
	perClient  = 30                  // reports a client may send a minute
	maxClients = 10_000              // clients counted at a time for that
	keep       = 1000                // reports kept, the newest
	maxAgeMS   = 7 * 24 * 3600 * 1e3 // older reports are dropped
	sharedName = "nel:latest"
)

// Options configure NEL (tempeh.yaml's nel).
type Options struct {
	Enabled bool `yaml:"enabled"`
	// Hosts the policy is sent for, as hosts takes them ("*.example.com");
	// empty: every host tempeh serves.
	Hosts []string `yaml:"hosts"`
	// MaxAge is how long a browser keeps the policy (and keeps sending
	// reports after nel is turned off).
	MaxAge time.Duration `yaml:"max_age"`
}

// Headers are the NEL and Report-To values for an origin
// (https://shop.example.com, as the browser asked for it): failures only,
// to tempeh's own endpoint on that origin.
func Headers(origin string, maxAge time.Duration) (nelValue, reportTo string) {
	secs := int64(maxAge / time.Second)
	n, _ := json.Marshal(struct {
		ReportTo string  `json:"report_to"`
		MaxAge   int64   `json:"max_age"`
		Failure  float64 `json:"failure_fraction"`
		Success  float64 `json:"success_fraction"`
	}{Group, secs, 1, 0})
	type endpoint struct {
		URL string `json:"url"`
	}
	r, _ := json.Marshal(struct {
		Group     string     `json:"group"`
		MaxAge    int64      `json:"max_age"`
		Endpoints []endpoint `json:"endpoints"`
	}{Group, secs, []endpoint{{origin + Path}}})
	return string(n), string(r)
}

// Entry is one report as tempeh keeps it.
type Entry struct {
	At        time.Time `json:"at"`   // when it failed: received, less the report's age
	Host      string    `json:"host"` // the site's
	URL       string    `json:"url"`  // the path and query that failed (secrets in the query redacted)
	Type      string    `json:"type"` // dns.name_not_resolved, tls.cert.name_invalid, tcp.reset, http.error, ...
	Phase     string    `json:"phase,omitempty"`
	Status    int       `json:"status,omitempty"` // HTTP status, for http.error
	ElapsedMS int64     `json:"elapsed_ms,omitempty"`
	Protocol  string    `json:"protocol,omitempty"`
	Method    string    `json:"method,omitempty"`
	ServerIP  string    `json:"server_ip,omitempty"` // the address the browser reached (tempeh's, or a CDN's)
	Client    string    `json:"client"`              // who sent the report: an address or its pseudonym
	Node      string    `json:"node,omitempty"`
}

// Shared is where the workers keep the reports together (cluster.redis):
// each adds what it takes, and every dashboard shows all of them.
type Shared interface {
	Node() string
	Push(ctx context.Context, name, value string, keep int, ttl time.Duration) error
	List(ctx context.Context, name string, n int) ([]string, error)
}

type kept struct {
	Entry
	shared bool
}

// Store keeps the reports.
type Store struct {
	shared Shared // nil without Redis

	mu      sync.Mutex
	recent  []kept
	minute  int64
	clients map[string]int

	Accepted atomic.Uint64 // reports kept
	Refused  atomic.Uint64 // reports dropped: malformed, another site's, too many
}

// NewStore makes a store; shared may be nil.
func NewStore(shared Shared) *Store {
	return &Store{shared: shared, clients: map[string]int{}}
}

// raw is a report as a browser posts it.
type raw struct {
	Age  float64 `json:"age"` // milliseconds
	Type string  `json:"type"`
	URL  string  `json:"url"`
	Body struct {
		ElapsedTime float64 `json:"elapsed_time"`
		Method      string  `json:"method"`
		Phase       string  `json:"phase"`
		Protocol    string  `json:"protocol"`
		ServerIP    string  `json:"server_ip"`
		StatusCode  float64 `json:"status_code"`
		Type        string  `json:"type"`
	} `json:"body"`
}

// ErrMalformed: the POST holds no list of reports.
var ErrMalformed = errors.New("not a list of reports")

// Take checks and keeps the reports one POST holds: host is the site it
// was sent to (normalized), client who sent it as tempeh shows clients,
// redact takes secrets out of a path and query. A report counts only for
// that site, over HTTPS, of the network-error kind, and only so many a
// minute from one client. It returns how many were kept.
func (s *Store) Take(ctx context.Context, data []byte, host, client string, redact func(string) string, now time.Time) (int, error) {
	var reports []raw
	if err := json.Unmarshal(data, &reports); err != nil {
		s.Refused.Add(1)
		return 0, ErrMalformed
	}
	if len(reports) > maxReports {
		s.Refused.Add(uint64(len(reports) - maxReports))
		reports = reports[:maxReports]
	}
	node := ""
	if s.shared != nil {
		node = s.shared.Node()
	}
	var took []Entry
	for _, r := range reports {
		e, ok := entry(r, host, client, node, redact, now)
		if !ok || !s.allow(client, now) {
			s.Refused.Add(1)
			continue
		}
		took = append(took, e)
	}
	for _, e := range took {
		s.keep(ctx, e)
	}
	s.Accepted.Add(uint64(len(took)))
	return len(took), nil
}

// entry reads one report, or false for one not to keep.
func entry(r raw, host, client, node string, redact func(string) string, now time.Time) (Entry, bool) {
	if r.Type != "network-error" || r.Age < 0 || r.Age > maxAgeMS {
		return Entry{}, false
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") != host {
		return Entry{}, false // another site's: a report names the page that failed, on this one
	}
	b := r.Body
	if !token(b.Type, 64) || !token(b.Phase, 32) && b.Phase != "" || !token(b.Protocol, 32) && b.Protocol != "" ||
		!token(b.Method, 16) && b.Method != "" || b.StatusCode < 0 || b.StatusCode > 999 || b.ElapsedTime < 0 {
		return Entry{}, false
	}
	target := u.EscapedPath()
	if target == "" {
		target = "/"
	}
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	if redact != nil {
		target = redact(target)
	}
	if len(target) > 512 {
		target = target[:512] + "…"
	}
	e := Entry{At: now.Add(-time.Duration(r.Age) * time.Millisecond).UTC(), Host: host, URL: target, Type: b.Type, Phase: b.Phase,
		Status: int(b.StatusCode), ElapsedMS: int64(min(b.ElapsedTime, float64(time.Hour/time.Millisecond))), Protocol: b.Protocol,
		Method: b.Method, Client: client, Node: node}
	if a, err := netip.ParseAddr(b.ServerIP); err == nil {
		e.ServerIP = a.Unmap().String()
	}
	return e, true
}

// token: what a report's words are, letters, digits and . _ - / (http/1.1).
func token(s string, n int) bool {
	if s == "" || len(s) > n {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-/", r)) {
			return false
		}
	}
	return true
}

// allow counts a report against its client's minute.
func (s *Store) allow(client string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := now.Unix() / 60; m != s.minute {
		s.minute = m
		clear(s.clients)
	}
	if s.clients[client] >= perClient || len(s.clients) >= maxClients && s.clients[client] == 0 {
		return false
	}
	s.clients[client]++
	return true
}

// keep records an entry here and, with Redis, in the workers' list. One
// that does not reach Redis is still listed, from this worker's memory.
func (s *Store) keep(ctx context.Context, e Entry) {
	k := kept{Entry: e}
	if s.shared != nil {
		if data, err := json.Marshal(e); err == nil {
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			k.shared = s.shared.Push(pctx, sharedName, string(data), keep, Window+time.Hour) == nil
			cancel()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recent = append(s.recent, k)
	if len(s.recent) > keep {
		s.recent = s.recent[len(s.recent)-keep:]
	}
}

// Latest is the reports kept, the newest failure first: with Redis every
// worker's, and this worker's that did not reach it; without, or with
// Redis not answering, this worker's.
func (s *Store) Latest(ctx context.Context) []Entry {
	s.mu.Lock()
	mine := slices.Clone(s.recent)
	s.mu.Unlock()
	var out []Entry
	listed := false
	if s.shared != nil {
		if items, err := s.shared.List(ctx, sharedName, keep); err == nil {
			listed = true
			for _, it := range items {
				var e Entry
				if json.Unmarshal([]byte(it), &e) == nil && !e.At.IsZero() {
					out = append(out, e)
				}
			}
		}
	}
	for _, k := range mine {
		if !listed || !k.shared {
			out = append(out, k.Entry)
		}
	}
	slices.SortStableFunc(out, func(a, b Entry) int { return b.At.Compare(a.At) })
	if len(out) > keep {
		out = out[:keep]
	}
	return out
}

// Count is how often one kind of failure was reported for a host.
type Count struct {
	Host  string    `json:"host"`
	Type  string    `json:"type"`
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

// Summary is what the reports of the last Window say.
type Summary struct {
	Counts  []Count `json:"counts"`  // the most reported first
	Latest  []Entry `json:"latest"`  // the newest, up to 25
	Reports int     `json:"reports"` // within the window, of the kept ones
	Capped  bool    `json:"capped,omitempty"`
}

// Summarize counts the reports of the last Window by host and kind.
func (s *Store) Summarize(ctx context.Context, now time.Time) Summary {
	all := s.Latest(ctx)
	sum := Summary{Counts: []Count{}, Latest: []Entry{}, Capped: len(all) >= keep}
	by := map[string]*Count{}
	for _, e := range all {
		if now.Sub(e.At) > Window {
			continue
		}
		sum.Reports++
		if len(sum.Latest) < 25 {
			sum.Latest = append(sum.Latest, e)
		}
		k := e.Host + " " + e.Type
		c := by[k]
		if c == nil {
			c = &Count{Host: e.Host, Type: e.Type}
			by[k] = c
		}
		c.Count++
		if e.At.After(c.Last) {
			c.Last = e.At
		}
	}
	for _, c := range by {
		sum.Counts = append(sum.Counts, *c)
	}
	slices.SortFunc(sum.Counts, func(a, b Count) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Host+a.Type, b.Host+b.Type)
	})
	return sum
}

// Check normalizes options for tempeh.yaml: the max_age default and its
// bounds.
func (o *Options) Check() error {
	if o.MaxAge == 0 {
		o.MaxAge = DefaultMaxAge
	}
	if o.MaxAge < time.Minute || o.MaxAge > 365*24*time.Hour {
		return fmt.Errorf("nel.max_age: from 1m to 8760h, got %s", o.MaxAge)
	}
	return nil
}
