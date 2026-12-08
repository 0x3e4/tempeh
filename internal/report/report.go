package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// API is AbuseIPDB's report endpoint.
const API = "https://api.abuseipdb.com/api/v2/report"

// Options are the reports' settings in effect.
type Options struct {
	Enabled    bool
	DryRun     bool // decide as for a report, send none
	DailyLimit int
	Cooldown   time.Duration // one report per address within it
	Key        string        // AbuseIPDB's, as its lookups take it
	// Comment goes after the rule's title: plain text of the operator's,
	// nothing of the request.
	Comment string
	// Rules: what to report a rule's block as, by its id, a pattern of ids
	// (path.Match), or "tag:<tag>"; over what the rule itself says.
	Rules    map[string][]int
	Endpoint string // tests: a server on this machine

	order []string // the patterns and tags of Rules, the most specific first
}

// Defaults are the settings where tempeh.yaml leaves them out.
const (
	DefaultDailyLimit = 50
	DefaultCooldown   = 24 * time.Hour
)

// Shared is what the workers share through Redis: an address reported, and
// the day's count.
type Shared interface {
	Incr(ctx context.Context, name string, ttl time.Duration) (int64, error)
}

// Latest is where the workers keep their latest outcomes together, when
// Shared has it too (cluster.redis): each worker adds its own, and the
// dashboard of any of them lists them all.
type Latest interface {
	Node() string
	Push(ctx context.Context, name, value string, keep int, ttl time.Duration) error
	List(ctx context.Context, name string, n int) ([]string, error)
}

const (
	latestName = "report:abuseipdb:latest"
	latestTTL  = 30 * 24 * time.Hour // after the last outcome: reports off a month leave none behind
)

// Check says why an address is not to be reported ("" if it is): the
// check before a report (lookups' AbuseIPDB answer).
type Check func(ctx context.Context, addr netip.Addr) (string, error)

// Outcome is what came of one block worth a report.
type Outcome struct {
	At         time.Time `json:"at"`
	IP         string    `json:"ip"`
	Rule       string    `json:"rule"`
	Categories []string  `json:"categories"`
	Result     string    `json:"result"` // reported, dry_run, skipped or failed
	Detail     string    `json:"detail,omitempty"`
	Score      int       `json:"score,omitempty"` // AbuseIPDB's confidence after the report
	ByHand     bool      `json:"by_hand,omitempty"`
	Node       string    `json:"node,omitempty"` // the worker's, with cluster.redis
}

// kept is an outcome this worker keeps, and whether the workers' list in
// Redis took it too.
type kept struct {
	Outcome
	shared bool
}

// Status is how reporting stands.
type Status struct {
	Today       int64     `json:"today"` // reports (or, in a dry run, would-be reports) today
	Full        bool      `json:"full,omitempty"`
	PausedUntil time.Time `json:"paused_until,omitzero"`
	Reported    int64     `json:"reported"` // since this worker started
	Skipped     int64     `json:"skipped"`
	Failed      int64     `json:"failed"`
	Dropped     int64     `json:"dropped,omitempty"`
	ByHand      int64     `json:"by_hand,omitempty"` // reported by hand since this worker started
	Recent      []Outcome `json:"recent"`            // this worker's; Latest has every worker's
}

const (
	queueSize  = 256
	keepRecent = 100
	maxSeen    = 10_000
)

type want struct {
	addr       netip.Addr
	rule       string
	title      string
	comment    string // a report by hand: its whole comment
	categories []int
	at         time.Time
}

// Reporter reports blocks to AbuseIPDB, one at a time, in the background.
type Reporter struct {
	opt    atomic.Pointer[Options]
	shared Shared
	latest Latest // nil without Redis
	check  Check
	log    *slog.Logger
	http   *http.Client
	now    func() time.Time
	queue  chan want

	mu     sync.Mutex
	recent []kept
	seen   map[netip.Addr]time.Time // addresses queued, against flooding the queue; and the cooldown without Redis
	byHand map[netip.Addr]time.Time // reported by hand: their cooldown without Redis, kept when the dry run changes
	day    string
	today  int64

	paused                    atomic.Int64
	reported, skipped, failed atomic.Int64
	byHandSent                atomic.Int64
	dropped                   atomic.Int64
}

// New makes a reporter; shared may be nil, check is asked before each
// report.
func New(opt Options, shared Shared, check Check, transport http.RoundTripper, log *slog.Logger) *Reporter {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	r := &Reporter{shared: shared, check: check, log: log, now: time.Now, queue: make(chan want, queueSize), seen: map[netip.Addr]time.Time{}, byHand: map[netip.Addr]time.Time{},
		http: &http.Client{Timeout: 15 * time.Second, Transport: tlslink.Transport(tlslink.Report, transport), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	r.latest, _ = shared.(Latest)
	r.Configure(opt)
	return r
}

// SetNow replaces the clock, for tests only, before Run.
func (r *Reporter) SetNow(now func() time.Time) { r.now = now }

// Configure takes up new settings.
func (r *Reporter) Configure(opt Options) {
	if r == nil {
		return
	}
	if opt.Cooldown <= 0 {
		opt.Cooldown = DefaultCooldown
	}
	if opt.DailyLimit < 0 {
		opt.DailyLimit = 0
	}
	if opt.Endpoint != "" {
		r.http.Transport = http.DefaultTransport
	}
	opt.order = order(opt.Rules)
	if old := r.opt.Load(); old != nil {
		if old.Key != opt.Key {
			r.paused.Store(0) // another key has another allowance
		}
		if old.DryRun != opt.DryRun {
			r.mu.Lock()
			clear(r.seen) // a dry run's cooldown holds no real report back
			r.mu.Unlock()
		}
	}
	r.opt.Store(&opt)
}

// Options are the settings in effect.
func (r *Reporter) Options() Options {
	if r == nil {
		return Options{}
	}
	return *r.opt.Load()
}

// Categories are what to report a match as, and where that comes from:
// none for a rule on others' word; else tempeh.yaml's for its id; else,
// of the patterns and tags that fit it, none if one of them says [], or
// the most specific (the longest pattern, then the tags, by name); else
// the rule's own report:.
func (r *Reporter) Categories(m *engine.Match) ([]int, string) {
	if m.ThirdParty {
		return nil, ""
	}
	o := r.opt.Load()
	if c, ok := o.Rules[m.Rule]; ok {
		return c, "tempeh.yaml"
	}
	var found []int
	for _, k := range o.order {
		if !Fits(k, m.Rule, m.Tags) {
			continue
		}
		if c := o.Rules[k]; len(c) == 0 {
			return nil, "tempeh.yaml" // left out on purpose, whatever else fits
		} else if found == nil {
			found = c
		}
	}
	if found != nil {
		return found, "tempeh.yaml"
	}
	c, _ := ParseCategories(m.Report)
	return c, "rule"
}

// Fits reports whether an entry of reports.abuseipdb.rules (a rule id, a
// pattern of ids or tag:<tag>) fits a rule.
func Fits(key, rule string, tags []string) bool {
	if tag, ok := strings.CutPrefix(key, "tag:"); ok {
		return slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, tag) })
	}
	if key == rule {
		return true
	}
	fits, _ := path.Match(key, rule)
	return fits
}

// order is the patterns and tags of rules, the most specific first: the
// patterns, longest first, then the tags; by name where that ties.
func order(rules map[string][]int) []string {
	var out []string
	for k := range rules {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b string) int {
		ta, tb := strings.HasPrefix(a, "tag:"), strings.HasPrefix(b, "tag:")
		switch {
		case ta != tb:
			if ta {
				return 1
			}
			return -1
		case len(a) != len(b):
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return out
}

// Consider queues a block for a report: the first rule that blocked it,
// enforced, and names what to report it as. The edge leaves out what is
// never reported (a trusted proxy, an address never escalated, a verified
// bot, a cross-site request). It never waits.
func (r *Reporter) Consider(addr netip.Addr, d *engine.Decision, at time.Time) {
	if r == nil || !r.opt.Load().Enabled || d.Action != engine.ActionBlock {
		return
	}
	var w want
	for i := range d.Matches {
		m := &d.Matches[i]
		// A rule's own match only: what tempeh adds of its limits (mcp.*,
		// limits.body.*) carries the client's words in its title.
		if m.Mode != engine.ModeEnforce || m.Action != engine.ActionBlock || m.Errored || m.Overruled ||
			m.Source != "policy" && m.Source != "sigma" || m.Phase != engine.PhaseRequest.String() {
			continue
		}
		if c, _ := r.Categories(m); len(c) > 0 {
			w = want{addr: addr.Unmap(), rule: m.Rule, title: m.Title, categories: c, at: at}
			break
		}
	}
	if w.categories == nil {
		return
	}
	now := r.now()
	if r.full(now) || now.UnixNano() < r.paused.Load() {
		return // nothing would go out: no check spent on it
	}
	r.mu.Lock()
	if t, ok := r.byHand[w.addr]; ok && now.Sub(t) < r.opt.Load().Cooldown {
		r.mu.Unlock()
		return // reported by hand: no automatic report follows within the cooldown
	}
	if t, ok := r.seen[w.addr]; ok && now.Sub(t) < r.opt.Load().Cooldown {
		r.mu.Unlock()
		return
	}
	if len(r.seen) >= maxSeen {
		r.prune(now)
	}
	r.seen[w.addr] = now
	r.mu.Unlock()
	select {
	case r.queue <- w:
	default:
		r.dropped.Add(1)
	}
}

// prune forgets addresses past the cooldown; r.mu is held. If all are
// within it, the oldest half goes.
func (r *Reporter) prune(now time.Time) {
	cd := r.opt.Load().Cooldown
	for a, t := range r.seen {
		if now.Sub(t) >= cd {
			delete(r.seen, a)
		}
	}
	for a := range r.seen {
		if len(r.seen) < maxSeen/2 {
			break
		}
		delete(r.seen, a)
	}
}

// Run reports what is queued until ctx ends.
func (r *Reporter) Run(ctx context.Context) {
	if r == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case w := <-r.queue:
			r.handle(ctx, w)
		}
	}
}

func (r *Reporter) handle(ctx context.Context, w want) {
	o := r.opt.Load()
	out := Outcome{At: r.now().UTC(), IP: w.addr.String(), Rule: w.rule}
	for _, c := range w.categories {
		out.Categories = append(out.Categories, CategoryName(c))
	}
	done := func(result, detail string) {
		out.Result, out.Detail = result, detail
		r.keep(ctx, out)
	}
	if !o.Enabled {
		return
	}
	// A dry run counts apart, so turning it off starts afresh.
	prefix := "report:abuseipdb:"
	if o.DryRun {
		prefix += "dry:"
	}
	if r.full(r.now()) {
		r.skipped.Add(1)
		done("skipped", fmt.Sprintf("today's %d reports are used up", o.DailyLimit))
		return
	}
	if until := r.paused.Load(); r.now().UnixNano() < until {
		r.skipped.Add(1)
		done("skipped", "AbuseIPDB's allowance is used up until "+time.Unix(0, until).UTC().Format(time.RFC3339))
		return
	}
	if first, err := r.once(ctx, prefix+"ip:"+out.IP, o.Cooldown); err != nil {
		r.failed.Add(1)
		done("failed", "the cooldown is not shared: "+err.Error())
		return
	} else if !first {
		return // reported (or decided on) by another worker within the cooldown
	}
	if r.check == nil {
		r.skipped.Add(1)
		done("skipped", "no check before the report: AbuseIPDB's lookups are not set up")
		return
	}
	why, err := r.check(ctx, w.addr)
	if err != nil {
		r.skipped.Add(1)
		done("skipped", "the check before the report failed: "+scrub(err.Error(), o.Key))
		return
	}
	if why != "" {
		r.skipped.Add(1)
		done("skipped", why)
		return
	}
	if n, err := r.count(ctx, prefix); err != nil {
		r.failed.Add(1)
		done("failed", "the daily count is not shared: "+err.Error())
		return
	} else if n > int64(o.DailyLimit) {
		r.skipped.Add(1)
		done("skipped", fmt.Sprintf("today's %d reports are used up", o.DailyLimit))
		return
	}
	if o.DryRun {
		r.log.Info("abuseipdb report (dry run)", "ip", out.IP, "rule", w.rule, "categories", strings.Join(out.Categories, ","))
		done("dry_run", Comment(w.title, w.rule, o.Comment))
		return
	}
	score, err := r.send(ctx, w, o)
	if errors.Is(err, ErrDuplicate) {
		r.skipped.Add(1)
		done("skipped", err.Error())
		return
	}
	if err != nil {
		r.failed.Add(1)
		r.log.Warn("abuseipdb report failed", "ip", out.IP, "rule", w.rule, "err", err)
		done("failed", err.Error())
		return
	}
	r.reported.Add(1)
	out.Score = score
	r.log.Info("abuseipdb report", "ip", out.IP, "rule", w.rule, "categories", strings.Join(out.Categories, ","))
	done("reported", "")
}

// CheckError is what the check before a report says against reporting an
// address (or that it could not tell); a report by hand may go anyway.
type CheckError struct{ Why string }

func (e *CheckError) Error() string { return e.Why }

// ByHand reports one address now, as the operator decided on it. It goes
// whatever enabled and dry_run say, which are for the reports tempeh makes
// itself, and outside the daily limit, which keeps a flood of blocks from
// spending AbuseIPDB's allowance. The check before a report still runs:
// what it says against the address is a *CheckError, unless anyway. A
// report sent, or tried, is kept with the latest outcomes; the address
// then counts as reported for the cooldown, so no automatic report of it
// follows.
func (r *Reporter) ByHand(ctx context.Context, addr netip.Addr, categories []int, text string, anyway bool) (Outcome, error) {
	if r == nil {
		return Outcome{}, errors.New("reports are not set up")
	}
	o := r.opt.Load()
	addr = addr.Unmap()
	if len(categories) == 0 {
		return Outcome{}, errors.New("no category: say what the address did")
	}
	if until := r.paused.Load(); r.now().UnixNano() < until {
		return Outcome{}, errors.New("AbuseIPDB's allowance is used up until " + time.Unix(0, until).UTC().Format(time.RFC3339))
	}
	if !anyway {
		if r.check == nil {
			return Outcome{}, &CheckError{Why: "no check before the report: AbuseIPDB's lookups are not set up"}
		}
		why, err := r.check(ctx, addr)
		if err != nil {
			return Outcome{}, &CheckError{Why: "the check before the report failed: " + scrub(err.Error(), o.Key)}
		}
		if why != "" {
			return Outcome{}, &CheckError{Why: why}
		}
	}
	w := want{addr: addr, comment: ByHandComment(text, o.Comment), categories: categories, at: r.now()}
	out := Outcome{At: r.now().UTC(), IP: addr.String(), ByHand: true}
	for _, c := range categories {
		out.Categories = append(out.Categories, CategoryName(c))
	}
	score, err := r.send(ctx, w, o)
	switch {
	case errors.Is(err, ErrDuplicate):
		out.Result, out.Detail = "skipped", err.Error()
	case err != nil:
		r.log.Warn("abuseipdb report by hand failed", "ip", out.IP, "err", err)
		out.Result, out.Detail = "failed", err.Error()
	default:
		r.byHandSent.Add(1) // apart from the automatic ones, which the facts count against the day's limit
		r.log.Info("abuseipdb report by hand", "ip", out.IP, "categories", strings.Join(out.Categories, ","))
		out.Result, out.Score = "reported", score
	}
	r.keep(ctx, out)
	if err != nil {
		return out, err
	}
	now := r.now()
	r.mu.Lock()
	for a, t := range r.byHand {
		if now.Sub(t) >= o.Cooldown {
			delete(r.byHand, a)
		}
	}
	if len(r.byHand) < maxSeen {
		r.byHand[addr] = now
	}
	r.mu.Unlock()
	if r.shared != nil {
		_, _ = r.shared.Incr(ctx, "report:abuseipdb:ip:"+out.IP, o.Cooldown)
	}
	return out, nil
}

// ByHandComment is what a report by hand says: the operator's text, that
// it came from tempeh by hand, then reports.abuseipdb.comment.
func ByHandComment(text, extra string) string {
	s := "Reported by hand from a self-hosted web application gateway (tempeh)"
	if t := plain(text, 300); t != "" {
		s = t + ": reported by hand from a self-hosted web application gateway (tempeh)"
	}
	if e := plain(extra, 300); e != "" {
		s += ". " + e
	}
	return s
}

// once reports whether this is the first time name is taken within ttl,
// across the workers with Redis.
func (r *Reporter) once(ctx context.Context, name string, ttl time.Duration) (bool, error) {
	if r.shared == nil {
		return true, nil // the queue's own memory (seen) holds the cooldown
	}
	n, err := r.shared.Incr(ctx, name, ttl)
	return n == 1, err
}

// count takes one of today's reports and says how many there are.
func (r *Reporter) count(ctx context.Context, prefix string) (int64, error) {
	today := r.now().UTC().Format("2006-01-02")
	r.mu.Lock()
	if r.day != today+prefix {
		r.day, r.today = today+prefix, 0
	}
	r.mu.Unlock()
	if r.shared != nil {
		n, err := r.shared.Incr(ctx, prefix+"day:"+today, 26*time.Hour)
		if err == nil {
			r.mu.Lock()
			r.today = n
			r.mu.Unlock()
		}
		return n, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.today++
	return r.today, nil
}

// Comment is what a report says: the rule's title (its id without one) and
// that tempeh blocked it, then the operator's text; nothing of the
// request, which can hold what is nobody else's.
func Comment(title, rule, extra string) string {
	t := plain(title, 160)
	if t == "" {
		t = plain(rule, 64)
	}
	s := t + ": request blocked by a self-hosted web application gateway (tempeh)"
	if e := plain(extra, 300); e != "" {
		s += ". " + e
	}
	return s
}

// plain is s on one line, without control characters, at most n characters.
func plain(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if c := []rune(s); len(c) > n {
		s = string(c[:n]) // characters, not bytes: a line in German is as long as one in English
	}
	return s
}

type apiErrors struct {
	Errors []struct {
		Detail string `json:"detail"`
		Status int    `json:"status"`
	} `json:"errors"`
	Data struct {
		Score int `json:"abuseConfidenceScore"`
	} `json:"data"`
}

// ErrDuplicate: AbuseIPDB had a report of the address within 15 minutes.
var ErrDuplicate = errors.New("AbuseIPDB had a report of the address within the last 15 minutes")

// send posts the report and reads AbuseIPDB's confidence after it.
func (r *Reporter) send(ctx context.Context, w want, o *Options) (int, error) {
	if o.Key == "" {
		return 0, errors.New("no AbuseIPDB key: set it under service keys, or TEMPEH_ABUSEIPDB_KEY")
	}
	cats := make([]string, len(w.categories))
	for i, c := range w.categories {
		cats[i] = strconv.Itoa(c)
	}
	comment := w.comment
	if comment == "" {
		comment = Comment(w.title, w.rule, o.Comment)
	}
	form := url.Values{"ip": {w.addr.String()}, "categories": {strings.Join(cats, ",")},
		"comment": {comment}, "timestamp": {w.at.UTC().Format(time.RFC3339)}}
	endpoint := API
	if o.Endpoint != "" {
		endpoint = o.Endpoint
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tempeh")
	req.Header.Set("Key", o.Key)
	resp, err := r.http.Do(req)
	if err != nil {
		return 0, errors.New(scrub(err.Error(), o.Key))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var a apiErrors
	_ = json.Unmarshal(body, &a)
	detail := ""
	if len(a.Errors) > 0 {
		detail = plain(scrub(a.Errors[0].Detail, o.Key), 200)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return a.Data.Score, nil
	case resp.StatusCode == http.StatusTooManyRequests && strings.Contains(detail, "once in 15 minutes"):
		return 0, ErrDuplicate
	case resp.StatusCode == http.StatusTooManyRequests:
		until := r.now().Add(time.Hour)
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 2*86400 {
			until = r.now().Add(time.Duration(s) * time.Second)
		}
		r.paused.Store(until.UnixNano())
		return 0, fmt.Errorf("AbuseIPDB's allowance is used up (429), until %s: %s", until.UTC().Format(time.RFC3339), detail)
	}
	return 0, fmt.Errorf("AbuseIPDB answered %d: %s", resp.StatusCode, detail)
}

func scrub(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "[key]")
}

// keep records an outcome here and, with Redis, in the workers' list. One
// that does not reach Redis is still listed, from this worker's memory.
func (r *Reporter) keep(ctx context.Context, o Outcome) {
	k := kept{Outcome: o}
	if r.latest != nil {
		k.Node = r.latest.Node()
		if data, err := json.Marshal(k.Outcome); err == nil {
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			k.shared = r.latest.Push(pctx, latestName, string(data), keepRecent, latestTTL) == nil
			cancel()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recent = append(r.recent, k)
	if len(r.recent) > keepRecent {
		r.recent = r.recent[len(r.recent)-keepRecent:]
	}
}

// Latest is the latest outcomes, the newest first: with Redis every
// worker's, and this worker's that did not reach it; without, or with
// Redis not answering, this worker's.
func (r *Reporter) Latest(ctx context.Context) []Outcome {
	if r == nil {
		return []Outcome{}
	}
	var out []Outcome
	var mine []kept
	r.mu.Lock()
	mine = slices.Clone(r.recent)
	r.mu.Unlock()
	listed := false
	if r.latest != nil {
		if items, err := r.latest.List(ctx, latestName, keepRecent); err == nil {
			listed = true
			for _, s := range items {
				var o Outcome
				if json.Unmarshal([]byte(s), &o) == nil && !o.At.IsZero() {
					out = append(out, o)
				}
			}
		}
	}
	for _, k := range mine {
		if !listed || !k.shared {
			out = append(out, k.Outcome)
		}
	}
	slices.SortStableFunc(out, func(a, b Outcome) int { return b.At.Compare(a.At) })
	if len(out) > keepRecent {
		out = out[:keepRecent]
	}
	if out == nil {
		out = []Outcome{}
	}
	return out
}

// Status is how reporting stands, the latest outcomes first.
func (r *Reporter) Status() Status {
	if r == nil {
		return Status{Recent: []Outcome{}}
	}
	o := r.opt.Load()
	st := Status{Reported: r.reported.Load(), Skipped: r.skipped.Load(), Failed: r.failed.Load(), Dropped: r.dropped.Load(), ByHand: r.byHandSent.Load()}
	if p := r.paused.Load(); r.now().UnixNano() < p {
		st.PausedUntil = time.Unix(0, p).UTC()
	}
	r.mu.Lock()
	prefix := "report:abuseipdb:"
	if o.DryRun {
		prefix += "dry:"
	}
	if r.day == r.now().UTC().Format("2006-01-02")+prefix {
		st.Today = r.today
	}
	st.Recent = make([]Outcome, 0, len(r.recent))
	for i := len(r.recent) - 1; i >= 0; i-- {
		st.Recent = append(st.Recent, r.recent[i].Outcome)
	}
	r.mu.Unlock()
	st.Full = st.Today >= int64(o.DailyLimit)
	return st
}

// full reports whether today's reports, as this worker last counted them
// (with Redis, all workers'), are used up: then no check is spent on an
// address that would not be reported anyway.
func (r *Reporter) full(now time.Time) bool {
	o := r.opt.Load()
	prefix := "report:abuseipdb:"
	if o.DryRun {
		prefix += "dry:"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.day == now.UTC().Format("2006-01-02")+prefix && r.today >= int64(o.DailyLimit) || o.DailyLimit == 0
}
