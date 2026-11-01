// Package notify sends alerts through Apprise (https://github.com/caronc/apprise),
// via its HTTP server apprise-api. Apprise knows about a hundred services
// (Discord, Slack, Telegram, ntfy, Matrix, Gotify, email, ...), so tempeh
// only speaks one small HTTP API and never holds the services' credentials
// itself: they are configured on the apprise-api side.
//
// Events are batched: everything that happens within one window is sent as
// a single message, so an attack produces a handful of alerts, not
// thousands.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

// Event kinds; Options.Events selects which are sent.
const (
	Escalation  = "escalation"   // a client was added to the kernel blocklist
	AttackStart = "attack"       // blocked requests per minute crossed the threshold
	AttackEnd   = "attack_end"   // sent with "attack": the attack subsided
	Bypass      = "bypass"       // protection was turned off, or back on
	Ban         = "ban"          // a ban was added through the admin API
	ReloadError = "reload_error" // rules failed to (re)load
	SigmaSync   = "sigma_sync"   // sigma.sync brought new rules
)

// Severities, as Apprise names them.
const (
	Info    = "info"
	Success = "success"
	Warning = "warning"
	Failure = "failure"
)

// Event is one thing worth telling a human about.
type Event struct {
	Kind     string
	Severity string
	Title    string
	Lines    []string
}

// Options configure the notifier.
type Options struct {
	AppriseURL string        `yaml:"apprise_url"` // apprise-api base URL; empty disables notifications
	Key        string        `yaml:"key"`         // configuration key on apprise-api (POST /notify/{key}); empty: stateless
	URLs       []string      `yaml:"urls"`        // stateless: Apprise URLs to send to (or set APPRISE_STATELESS_URLS on apprise-api)
	Tag        string        `yaml:"tag"`         // with a key: which of its destinations
	Events     []string      `yaml:"events"`      // kinds to send
	Batch      time.Duration `yaml:"batch"`       // collect events this long before sending
	Timeout    time.Duration `yaml:"timeout"`

	// AttackBlocksPerMin: more blocked requests than this in a minute
	// starts an "attack"; it ends after 5 minutes below half of it.
	AttackBlocksPerMin int `yaml:"attack_blocks_per_min"`
}

// Notifier queues events and delivers them in batches.
type Notifier struct {
	opt        Options
	log        *slog.Logger
	queue      chan Event
	client     *http.Client
	retryDelay time.Duration
	Dropped    atomic.Uint64
	Sent       atomic.Uint64
	Failed     atomic.Uint64
}

// New returns nil when notifications are disabled; a nil *Notifier is safe
// to use (Notify does nothing).
func New(opt Options, log *slog.Logger) *Notifier {
	if opt.AppriseURL == "" {
		return nil
	}
	if opt.Batch <= 0 {
		opt.Batch = 30 * time.Second
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	return &Notifier{opt: opt, log: log, queue: make(chan Event, 1024),
		client: &http.Client{Timeout: opt.Timeout}, retryDelay: 5 * time.Second}
}

// Enabled reports whether events of this kind are sent.
func (n *Notifier) Enabled(kind string) bool {
	if n == nil {
		return false
	}
	if kind == AttackEnd {
		kind = AttackStart
	}
	return slices.Contains(n.opt.Events, kind)
}

// Notify queues an event without blocking; it is dropped if the queue is
// full (which only happens if Apprise is unreachable for a long time).
func (n *Notifier) Notify(ev Event) {
	if !n.Enabled(ev.Kind) {
		return
	}
	select {
	case n.queue <- ev:
	default:
		n.Dropped.Add(1)
	}
}

// Run delivers queued events until ctx is cancelled, then flushes.
func (n *Notifier) Run(ctx context.Context) {
	if n == nil {
		return
	}
	var batch []Event
	var timer <-chan time.Time
	for {
		select {
		case ev := <-n.queue:
			batch = append(batch, ev)
			if timer == nil {
				timer = time.After(n.opt.Batch)
			}
		case <-timer:
			n.deliver(ctx, batch)
			batch, timer = nil, nil
		case <-ctx.Done():
			if len(batch) > 0 {
				flushCtx, cancel := context.WithTimeout(context.Background(), n.opt.Timeout)
				n.deliver(flushCtx, batch)
				cancel()
			}
			return
		}
	}
}

const maxLines = 25

// compose turns a batch into one message.
func compose(batch []Event) (title, body, severity string) {
	rank := map[string]int{Info: 0, Success: 1, Warning: 2, Failure: 3}
	severity = Info
	for _, ev := range batch {
		if rank[ev.Severity] > rank[severity] {
			severity = ev.Severity
		}
	}
	if len(batch) == 1 {
		title = "tempeh: " + batch[0].Title
	} else {
		counts := map[string]int{}
		var kinds []string
		for _, ev := range batch {
			if counts[ev.Kind] == 0 {
				kinds = append(kinds, ev.Kind)
			}
			counts[ev.Kind]++
		}
		parts := make([]string, len(kinds))
		for i, k := range kinds {
			parts[i] = fmt.Sprintf("%d× %s", counts[k], strings.ReplaceAll(k, "_", " "))
		}
		title = "tempeh: " + strings.Join(parts, ", ")
	}
	var lines []string
	for _, ev := range batch {
		if len(batch) > 1 {
			lines = append(lines, "• "+ev.Title)
			for _, l := range ev.Lines {
				lines = append(lines, "  "+l)
			}
		} else {
			lines = append(lines, ev.Lines...)
		}
	}
	if len(lines) > maxLines {
		more := len(lines) - maxLines
		lines = append(lines[:maxLines], fmt.Sprintf("… and %d more lines", more))
	}
	return title, strings.Join(lines, "\n"), severity
}

type payload struct {
	URLs   string `json:"urls,omitempty"`
	Title  string `json:"title"`
	Body   string `json:"body"`
	Type   string `json:"type"`
	Format string `json:"format"`
	Tag    string `json:"tag,omitempty"`
}

func (n *Notifier) deliver(ctx context.Context, batch []Event) {
	if len(batch) == 0 {
		return
	}
	title, body, severity := compose(batch)
	p := payload{Title: title, Body: body, Type: severity, Format: "text", Tag: n.opt.Tag}
	path := "/notify/"
	if n.opt.Key != "" {
		path += n.opt.Key
	} else {
		p.URLs = strings.Join(n.opt.URLs, " ")
	}
	data, _ := json.Marshal(p)
	for attempt := 1; ; attempt++ {
		retry, err := n.post(ctx, strings.TrimRight(n.opt.AppriseURL, "/")+path, data)
		if err == nil {
			n.Sent.Add(1)
			return
		}
		n.log.Warn("notification failed", "err", err, "attempt", attempt)
		if !retry || attempt == 2 {
			n.Failed.Add(1)
			return
		}
		select {
		case <-ctx.Done():
			n.Failed.Add(1)
			return
		case <-time.After(n.retryDelay):
		}
	}
}

// post sends one request. retry reports whether trying again could help:
// network errors and 5xx, but not 424, where some destinations may already
// have received the message and a retry would duplicate it.
func (n *Notifier) post(ctx context.Context, url string, data []byte) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req) // user:pass@ in apprise_url becomes Basic auth
	if err != nil {
		return true, err
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		return false, nil
	case resp.StatusCode == http.StatusFailedDependency:
		return false, fmt.Errorf("apprise: some destinations failed or no tag matched (HTTP 424)")
	}
	return resp.StatusCode >= 500, fmt.Errorf("apprise: HTTP %d", resp.StatusCode)
}

// Untrusted turns attacker-influenced text into something safe to put in
// a chat message: one line, no control characters, no mass mentions, no
// link markup, bounded length. Chat services render even "plain text" as
// markup (Discord turns [text](url) into a masked link and auto-links bare
// URLs), so the characters that form links are replaced. Prefer not to
// include free-form attacker text at all; see Path.
func Untrusted(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = inert.Replace(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return s
}

var inert = strings.NewReplacer(
	// "@everyone"/"@here" would ping a whole Discord or Slack; a zero-width
	// space after '@' keeps the text readable but inert.
	"@", "@\u200b",
	// Slack-style <!channel> and <url|label>.
	"<", "‹", ">", "›",
	// Markdown links [label](url) and images ![..](..).
	"[", "⁅", "]", "⁆",
	// Auto-linked URLs: "https://x" no longer parses as one.
	"://", ":\u200b//",
)

// Path renders a request path for an alert: only characters that occur in
// ordinary paths survive (others become '_'), there is never a query
// string (it may carry tokens), and dots are broken up so chat services
// cannot auto-link "/evil.example/login" as a domain.
func Path(p string, max int) string {
	var b strings.Builder
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("/-_~%+,=", r):
			b.WriteRune(r)
		case r == '.':
			b.WriteString(".\u200b")
		default:
			b.WriteByte('_')
		}
	}
	return Untrusted(b.String(), max)
}
