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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// Event kinds; Options.Events selects which are sent.
const (
	Escalation   = "escalation"    // a client was added to the kernel blocklist
	AttackStart  = "attack"        // blocked requests per minute crossed the threshold
	AttackEnd    = "attack_end"    // sent with "attack": the attack subsided
	Bypass       = "bypass"        // protection was turned off, or back on
	Ban          = "ban"           // a ban was added through the admin API
	ReloadError  = "reload_error"  // rules failed to (re)load
	SigmaSync    = "sigma_sync"    // sigma.sync brought new rules
	RuleSource   = "rule_source"   // a source of rule_sources brought new or changed rules
	MCP          = "mcp"           // an MCP client acted, or one of its tokens turned up where it should not
	Anomaly      = "anomaly"       // traffic left what is normal for the hour, and came back (internal/learn)
	LoginUnusual = "login_unusual" // a good login came from a place new to its account (login.unusual)
	PageScript   = "page_script"   // a site's pages ran a script from, or sent data to, an origin new to them (page_scripts)
	EdgePush     = "edge_push"     // the list at the CDN is not kept as it should be, and when it is again (edge_push)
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

// Kinds are the kinds of events, in the order the dashboard offers them,
// each with what it means.
var Kinds = []struct{ Kind, Means string }{
	{AttackStart, "blocked requests per minute crossed attack_blocks_per_min, and when it ended"},
	{Escalation, "a client went to the kernel blocklist, or a repeat offender was banned"},
	{Bypass, "protection was turned off or on, or everyone is challenged"},
	{Ban, "a ban was added on the dashboard or through the admin API"},
	{ReloadError, "rules or tempeh.yaml failed to load"},
	{SigmaSync, "the Sigma sync brought new or changed rules"},
	{RuleSource, "a subscription brought new rules, or changes that wait to be taken"},
	{MCP, "an MCP client banned, unbanned, forgave or challenged everyone, or showed a token that was used before"},
	{Anomaly, "traffic left what is normal for the hour: a rise, a drop or many new visitors, and when it ended"},
	{LoginUnusual, "a good login came from a country, a data centre or Tor its account never logged in from, or farther from its last one than anyone travels"},
	{EdgePush, "the list of bans at the CDN cannot be kept: people whose ban is over are still refused there, or new bans do not reach it; and when it is kept again"},
	{PageScript, "a site's pages ran a script from an origin new to them, or sent data to one, as several visitors' browsers reported; and once a day when a host's inventory of them is full"},
}

// Notifier queues events and delivers them in batches. Its options can be
// changed while it runs (Configure); without an Apprise server it sends
// nothing.
type Notifier struct {
	opt        atomic.Pointer[Options]
	log        *slog.Logger
	queue      chan Event
	client     *http.Client
	retryDelay time.Duration
	Dropped    atomic.Uint64
	Sent       atomic.Uint64
	Failed     atomic.Uint64
	lastSent   atomic.Int64 // unix nanoseconds of the last delivery that worked
	lastErr    atomic.Pointer[DeliveryFailure]
}

// DeliveryFailure is the last delivery that did not work.
type DeliveryFailure struct {
	At  time.Time `json:"at"`
	Err string    `json:"err"`
}

// New makes a notifier; with no apprise_url it sends nothing until
// Configure gives it one.
func New(opt Options, log *slog.Logger) *Notifier {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	// Its address can be set on the dashboard: never the cloud's metadata.
	// Loopback stays, where an Apprise server on the same host listens.
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.MetadataControl}
	t.DialContext = d.DialContext
	n := &Notifier{log: log, queue: make(chan Event, 1024), retryDelay: 5 * time.Second,
		client: &http.Client{Transport: tlslink.Transport(tlslink.Alert, t), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	n.Configure(opt)
	return n
}

// Configure takes up new options: the next batch goes out with them.
func (n *Notifier) Configure(opt Options) {
	if n == nil {
		return
	}
	if opt.Batch <= 0 {
		opt.Batch = 30 * time.Second
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	opt.URLs = slices.Clone(opt.URLs)
	opt.Events = slices.Clone(opt.Events)
	n.opt.Store(&opt)
}

// Options are the options in use.
func (n *Notifier) Options() Options {
	if n == nil {
		return Options{}
	}
	return *n.opt.Load()
}

// Enabled reports whether events of this kind are sent.
func (n *Notifier) Enabled(kind string) bool {
	if n == nil {
		return false
	}
	if kind == AttackEnd {
		kind = AttackStart
	}
	o := n.opt.Load()
	return o.AppriseURL != "" && slices.Contains(o.Events, kind)
}

// LastSent is when a delivery last worked; zero before the first.
func (n *Notifier) LastSent() time.Time {
	if n == nil || n.lastSent.Load() == 0 {
		return time.Time{}
	}
	return time.Unix(0, n.lastSent.Load())
}

// LastFailure is the last delivery that did not work, nil if none did.
func (n *Notifier) LastFailure() *DeliveryFailure {
	if n == nil {
		return nil
	}
	return n.lastErr.Load()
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
				timer = time.After(n.opt.Load().Batch)
			}
		case <-timer:
			n.deliver(ctx, batch)
			batch, timer = nil, nil
		case <-ctx.Done():
			if len(batch) > 0 {
				flushCtx, cancel := context.WithTimeout(context.Background(), n.opt.Load().Timeout)
				n.deliver(flushCtx, batch)
				cancel()
			}
			return
		}
	}
}

// Test sends one message now, outside any batch, and says whether Apprise
// took it: for the dashboard's "send a test".
func (n *Notifier) Test(ctx context.Context, by string) error {
	if n == nil || n.opt.Load().AppriseURL == "" {
		return errors.New("no Apprise server is set (notify.apprise_url)")
	}
	o := n.opt.Load()
	line := "Sent from the dashboard. Alerts reach you this way."
	if by != "" {
		line = "Sent from the dashboard by " + Untrusted(by, 64) + ". Alerts reach you this way."
	}
	title, body, severity := compose([]Event{{Kind: "test", Severity: Info, Title: "test notification", Lines: []string{line}}})
	_, err := n.post(ctx, o, n.request(o, title, body, severity))
	n.record(err)
	return err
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

// request is what goes to apprise-api for one message: the path (a key's,
// or the stateless one) and the body.
type request struct {
	path string
	data []byte
}

func (n *Notifier) request(o *Options, title, body, severity string) request {
	p := payload{Title: title, Body: body, Type: severity, Format: "text", Tag: o.Tag}
	path := "/notify/"
	if o.Key != "" {
		path += url.PathEscape(o.Key)
	} else {
		p.URLs = strings.Join(o.URLs, " ")
	}
	data, _ := json.Marshal(p)
	return request{path: path, data: data}
}

func (n *Notifier) deliver(ctx context.Context, batch []Event) {
	if len(batch) == 0 {
		return
	}
	o := n.opt.Load()
	if o.AppriseURL == "" { // switched off while the batch filled
		return
	}
	title, body, severity := compose(batch)
	req := n.request(o, title, body, severity)
	for attempt := 1; ; attempt++ {
		retry, err := n.post(ctx, o, req)
		if err == nil {
			n.record(nil)
			return
		}
		n.log.Warn("notification failed", "err", err, "attempt", attempt)
		if !retry || attempt == 2 {
			n.record(err)
			return
		}
		select {
		case <-ctx.Done():
			n.record(ctx.Err())
			return
		case <-time.After(n.retryDelay):
		}
	}
}

// record counts a delivery that worked or did not.
func (n *Notifier) record(err error) {
	if err == nil {
		n.Sent.Add(1)
		n.lastSent.Store(time.Now().UnixNano())
		return
	}
	n.Failed.Add(1)
	n.lastErr.Store(&DeliveryFailure{At: time.Now().UTC(), Err: err.Error()})
}

// post sends one request. retry reports whether trying again could help:
// network errors and 5xx, but not 424, where some destinations may already
// have received the message and a retry would duplicate it. Its errors
// name no URL: the destinations and a key or password may be in it.
func (n *Notifier) post(ctx context.Context, o *Options, r request) (retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(o.AppriseURL, "/")+r.path, bytes.NewReader(r.data))
	if err != nil {
		return false, errors.New("apprise: not a URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req) // user:pass@ in apprise_url becomes Basic auth
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return true, fmt.Errorf("apprise: %w", err)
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
