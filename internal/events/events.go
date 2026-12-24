// Package events records every decision: in a ring buffer for the admin
// API and as JSON lines on disk for analysis, SIEM ingestion and replay.
package events

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/flock"
)

// Event is one request and what tempeh did with it.
type Event struct {
	Request         engine.Request  `json:"request"`
	Decision        engine.Decision `json:"decision"`
	ResponseMatches []engine.Match  `json:"response_matches,omitempty"`
	Ban             string          `json:"ban,omitempty"`
	DurationMS      float64         `json:"duration_ms"`
	Node            string          `json:"node,omitempty"` // the worker that decided
	// ResponseBytes is the body of a forwarded response, as sent.
	ResponseBytes int64 `json:"response_bytes,omitempty"`
	// Upstream is what the upstream did for a request tempeh sent it.
	Upstream Upstream `json:"upstream,omitzero"`
	// ContentType is the media type of the answer the client got, the
	// upstream's or tempeh's own, without its parameters ("text/html").
	ContentType string `json:"content_type,omitempty"`
	// Saved: tempeh answered and the upstream never saw the request.
	// SavedBytes estimates what it would have sent (cost.Learner.Size).
	Saved      bool  `json:"saved,omitempty"`
	SavedBytes int64 `json:"saved_bytes,omitempty"`
	// Markdown says what was done with the answer to a request an agent
	// asked Markdown for (markdown.hosts): converted, native (the upstream
	// answered it), not_html, too_large, unread, busy.
	Markdown string `json:"markdown,omitempty"`
	// Cache says what the cache did for a request on a host it keeps
	// (cache.hosts): hit, miss, expired, revalidated, updating, stale,
	// bypass, dynamic; CacheReason why it bypassed it, or kept nothing.
	Cache       string `json:"cache,omitempty"`
	CacheReason string `json:"cache_reason,omitempty"`
	// History says where a decision older than the ring was read back from
	// (events.history): "graylog", "loki", "opensearch" or "elasticsearch".
	// Partial: it holds only the fields log shipping sends, not the trace
	// (the output's include_event was off). Link opens it there (Graylog).
	History string `json:"history,omitempty"`
	Partial bool   `json:"partial,omitempty"`
	Link    string `json:"link,omitempty"`
}

// Upstream is what the upstream did for a request: how long it took to the
// first byte of its answer, in ms, and the status it answered with (the
// client may have got tempeh's own: a response withheld); whether that came on a connection
// opened for it, and how long that connection (the name looked up and
// connected) and its TLS handshake took; or why it gave no answer:
// connect, timeout, tls, closed, no_server or other.
type Upstream struct {
	MS        float64 `json:"ms,omitempty"`
	Status    int     `json:"status,omitempty"`
	Opened    bool    `json:"opened,omitempty"`
	ConnectMS float64 `json:"connect_ms,omitempty"`
	TLSMS     float64 `json:"tls_ms,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// HistoryOptions say where decisions older than the ring are read back
// from: the log system log shipping sends them to (events.history).
type HistoryOptions struct {
	From    string   `yaml:"from"`    // "" (off), graylog, loki, opensearch or elasticsearch
	URL     string   `yaml:"url"`     // https://graylog.example.com, http://loki:3100, https://opensearch:9200
	Token   string   `yaml:"token"`   // env:NAME (or file:/path): the token, or with User the password
	Streams []string `yaml:"streams"` // graylog: stream ids to search; none: every stream the token may read
	// User signs in with a password (Token) instead of a token: Loki behind
	// a gateway, OpenSearch and Elasticsearch with basic auth.
	User string `yaml:"user"`
	// Tenant is Loki's X-Scope-OrgID, for a Loki with several tenants.
	Tenant string `yaml:"tenant"`
	// Labels pick tempeh's streams in Loki besides app and stream: the
	// loki output's static labels ({env: prod}).
	Labels map[string]string `yaml:"labels"`
	// Index is the index (or pattern) of OpenSearch or Elasticsearch that
	// holds tempeh's records: logs-tempeh-*, graylog_*.
	Index string `yaml:"index"`
	// TimeField is the field the records' time is in there (@timestamp;
	// timestamp in a Graylog index).
	TimeField string `yaml:"time_field"`
	// MaxAge is how far back a search reaches (default 30 days).
	MaxAge  time.Duration `yaml:"max_age"`
	Timeout time.Duration `yaml:"timeout"` // per search (default 10s)
	// TLSVerify: full (default), ignore_expiry or off (a self-signed
	// certificate on an internal network); CAFile adds a CA to trust.
	TLSVerify string `yaml:"tls_verify"`
	CAFile    string `yaml:"ca_file"`
}

// Options configure the event log.
type Options struct {
	Path          string   `yaml:"path"`           // JSONL file; "-" for stdout, "" to disable
	MaxSizeMB     int      `yaml:"max_size_mb"`    // rotate to <path>.1 beyond this size
	Ring          int      `yaml:"ring"`           // events kept in memory for the API
	SampleAllowed float64  `yaml:"sample_allowed"` // fraction of clean allowed requests written to disk
	Redact        []string `yaml:"redact_headers"` // header values never stored
	// RedactQuery lists query parameter names whose values are never
	// stored (reset tokens, OAuth codes, API keys in URLs). A name matches
	// if it contains one of these words; nil means DefaultRedactQuery.
	RedactQuery []string `yaml:"redact_query_params"`
	// History reads decisions older than the ring back from the log system
	// log shipping sends them to.
	History HistoryOptions `yaml:"history"`

	// Node names this worker when several share a data directory. Each
	// writes its own log, <name>.<node>.jsonl next to Path, and reads the
	// others' (see Follow).
	Node string `yaml:"-"`
}

// File is the log this worker writes: Path, or with a node name
// events.<node>.jsonl for a Path of events.jsonl.
func (o Options) File() string {
	if o.Node == "" || o.Path == "" || o.Path == "-" {
		return o.Path
	}
	ext := filepath.Ext(o.Path)
	return strings.TrimSuffix(o.Path, ext) + "." + o.Node + ext
}

// Log is safe for concurrent use. Disk writes happen on a background
// goroutine so a slow disk never stalls request handling; if the queue is
// full, events are dropped (and counted) rather than blocking.
type Log struct {
	opt         Options
	file        string // opt.File()
	unlock      func() // releases the claim on file
	redact      map[string]bool
	redactToo   sync.Map // header names (string) RedactHeader added
	redactQuery []string

	mu sync.Mutex
	// ring holds the newest events. A kept event is never changed, only its
	// slot replaced: readers walk a Snapshot of the pointers, outside mu.
	ring []*Event
	next int
	full bool

	// Tap, if set before the first Record, receives every event after
	// redaction (log shipping). It must not block or keep the pointer.
	Tap func(*Event)
	// Quiet, if set before the first Record, names events that do not move
	// Gen: the dashboard's own requests, when tempeh forwards its host,
	// would otherwise make the dashboard fetch again, and again.
	Quiet func(*Event) bool

	queue   chan []byte
	queued  atomic.Int64  // bytes waiting in queue
	gen     atomic.Uint64 // one more with every event kept (Gen)
	done    chan struct{}
	Dropped atomic.Uint64

	peerMu sync.Mutex
	peers  map[string]*tail // the other workers' logs, by path

	// With ShareVia: the cluster, its stream of decisions, and where
	// Follow reads on in it.
	cluster   *cluster.Cluster
	stream    *cluster.Stream
	streamPos string
	// streamFailed: the last read of the stream failed, and the log said so.
	streamFailed bool
	// fresh: this worker's log was empty when it opened (a new disk), so
	// its earlier decisions are only in the stream.
	fresh bool
}

// claimWait is how long Open waits for another process to release the
// log (a worker being replaced finishing its last requests).
var claimWait = 30 * time.Second

// Limits on what one event stores, so a client sending huge URLs or headers
// cannot make the ring buffer and the disk queue grow without bound.
const (
	maxFieldBytes  = 2048
	maxShortBytes  = 256 // host, method, SNI, ...
	maxHeaderBytes = 8192
	maxHeaders     = 64 // names: a browser sends about 20
	maxListItems   = 32 // MCP tools, body fields, ...
	maxQueueBytes  = 64 << 20
)

// omittedHeader counts the headers an event leaves out.
const omittedHeader = "…omitted"

// Open creates the log and starts its writer.
func Open(opt Options) (*Log, error) {
	if opt.Ring <= 0 {
		opt.Ring = 10000
	}
	l := &Log{opt: opt, file: opt.File(), redact: map[string]bool{}, ring: make([]*Event, opt.Ring),
		done: make(chan struct{}), peers: map[string]*tail{}}
	for _, h := range opt.Redact {
		l.redact[strings.ToLower(h)] = true
	}
	words := opt.RedactQuery
	if words == nil {
		words = DefaultRedactQuery
	}
	for _, w := range words {
		l.redactQuery = append(l.redactQuery, strings.ToLower(w))
	}
	if opt.Path == "" {
		close(l.done)
		return l, nil
	}
	var w io.Writer = os.Stdout
	var f *os.File
	var size int64
	if opt.Path != "-" {
		// Two processes appending to and rotating the same file would lose
		// events. A worker being replaced may still be finishing its last
		// requests, so wait for it a little.
		unlock, err := flock.TryLock(lockPath(l.file), claimWait)
		if errors.Is(err, flock.ErrLocked) {
			return nil, fmt.Errorf("%s is written by another running tempeh; give each worker its own cluster.node", l.file)
		}
		if err != nil {
			return nil, err
		}
		f, err = os.OpenFile(l.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			unlock()
			return nil, err
		}
		l.unlock = unlock
		if st, err := f.Stat(); err == nil {
			size = st.Size()
		}
		_, rotated := os.Stat(l.file + ".1")
		l.fresh = size == 0 && rotated != nil
		w = f
	}
	l.queue = make(chan []byte, 8192)
	go l.writer(w, f, size)
	return l, nil
}

func (l *Log) writer(w io.Writer, f *os.File, size int64) {
	defer close(l.done)
	bw := bufio.NewWriterSize(w, 64<<10)
	max := int64(l.opt.MaxSizeMB) << 20
	failing := false
	for line := range l.queue {
		l.queued.Add(-int64(len(line)))
		n, err := bw.Write(line)
		if err == nil && len(l.queue) == 0 {
			err = bw.Flush()
		}
		size += int64(n)
		if err != nil {
			// bufio keeps an error for good: start over, so a full disk
			// costs the events while it lasts, not the rest of the run.
			l.Dropped.Add(1)
			if !failing {
				slog.Error("event log write failed; events are dropped until it works again", "path", l.file, "err", err)
			}
			failing = true
			bw.Reset(w)
			continue
		}
		failing = false
		if f != nil && max > 0 && size > max {
			bw.Flush()
			nf, err := rotate(f, l.file)
			if err != nil {
				slog.Error("cannot reopen event log; events are no longer written to disk", "path", l.file, "err", err)
				f, w = nil, io.Discard
				bw.Reset(w)
				continue
			}
			f, size = nf, 0
			bw.Reset(f)
		}
	}
	bw.Flush()
	if f != nil {
		f.Close()
	}
}

func rotate(f *os.File, path string) (*os.File, error) {
	f.Close()
	if err := os.Rename(path, path+".1"); err != nil {
		// Keep appending to the same file rather than losing events.
		slog.Warn("event log rotation failed, continuing in the same file", "path", path, "err", err)
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
}

// Close flushes pending events.
func (l *Log) Close() {
	if l.queue != nil {
		close(l.queue)
	}
	<-l.done
	if l.unlock != nil {
		l.unlock()
	}
	l.peerMu.Lock()
	for path, t := range l.peers {
		t.close()
		delete(l.peers, path)
	}
	l.peerMu.Unlock()
}

// Record stores an event. Header values listed in Redact are replaced and
// cookies keep only their names.
func (l *Log) Record(ev Event) {
	// Every string that comes from the client is bounded before it is
	// kept: the ring holds thousands of events, so one oversized field per
	// request would add up to gigabytes.
	r := &ev.Request
	r.Headers = l.redacted(r.Headers)
	r.Path = truncate(r.Path, maxFieldBytes)
	r.Route = truncate(r.Route, maxFieldBytes)
	r.Query = truncate(redactQuery(r.Query, l.redactQuery), maxFieldBytes)
	m := &r.MCP
	m.Endpoint, m.ProtocolVersion = truncate(m.Endpoint, maxShortBytes), truncate(m.ProtocolVersion, maxShortBytes)
	m.Methods, m.Tools, m.Prompts = shortList(m.Methods), shortList(m.Tools), shortList(m.Prompts)
	m.Resources = shortList(m.Resources)
	for i, u := range m.Resources {
		if strings.Contains(u, "?") {
			m.Resources[i] = redactURL(u, l.redactQuery, 0)
		}
	}
	r.Body.Fields = shortList(r.Body.Fields)
	r.QuerySQLi, r.QueryXSS = shortList(r.QuerySQLi), shortList(r.QueryXSS)
	r.Body.SQLi, r.Body.XSS = shortList(r.Body.SQLi), shortList(r.Body.XSS)
	for _, f := range []*string{&r.Method, &r.Host, &r.Proto, &r.Scheme, &r.ClientIP,
		&r.TLS.SNI, &r.TLS.ALPN, &r.TLS.JA4, &r.TLS.Version, &r.Client.Bot, &r.Client.UAFamily} {
		*f = truncate(*f, maxShortBytes)
	}
	if len(r.TLS.JA4R) > 1024 { // fingerprint.MaxJA4R: past it the raw form is not kept, never cut
		r.TLS.JA4R = ""
	}
	ev.Ban = truncate(ev.Ban, maxShortBytes)
	ev.Decision.Reason = truncate(ev.Decision.Reason, maxFieldBytes)
	// A rule's error can quote the request it failed on (CEL does).
	errs := make([]string, 0, min(len(ev.Decision.Errors), maxListItems))
	for _, e := range ev.Decision.Errors[:min(len(ev.Decision.Errors), maxListItems)] {
		errs = append(errs, truncate(e, maxShortBytes))
	}
	ev.Decision.Errors = errs
	ev.Node = l.opt.Node
	if l.Tap != nil {
		l.Tap(&ev)
	}

	l.keep(ev)

	if l.queue == nil && l.stream == nil {
		return
	}
	clean := ev.Decision.Action == engine.ActionAllow && ev.Decision.ShadowAction == engine.ActionAllow &&
		len(ev.Decision.Matches) == 0 && len(ev.ResponseMatches) == 0
	if clean && l.opt.SampleAllowed < 1 && rand.Float64() >= l.opt.SampleAllowed {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	if l.stream != nil {
		l.stream.Add(line)
	}
	if l.queue == nil {
		return
	}
	if l.queued.Load() > maxQueueBytes {
		l.Dropped.Add(1)
		return
	}
	line = append(line, '\n')
	select {
	case l.queue <- line:
		l.queued.Add(int64(len(line)))
	default:
		l.Dropped.Add(1)
	}
}

// RedactHeader keeps a header's values out from now on, beside
// redact_headers: one a reload names, while the log stays open.
func (l *Log) RedactHeader(name string) {
	if l != nil && name != "" {
		l.redactToo.Store(strings.ToLower(name), true)
	}
}

// RedactURL is a path and query (or a URL) with the values of
// redact_query_params redacted, as a decision keeps its query: for what
// tempeh keeps besides decisions, such as the reports of browsers.
func (l *Log) RedactURL(u string) string {
	if l == nil {
		return redactURL(u, DefaultRedactQuery, 0)
	}
	return redactURL(u, l.redactQuery, 0)
}

// DefaultRedactQuery covers the usual names of secrets carried in URLs.
var DefaultRedactQuery = []string{"token", "secret", "password", "passwd", "pwd", "signature", "sig",
	"apikey", "api_key", "key", "code", "session", "jwt", "auth", "otp", "ticket", "credential"}

// redactQuery replaces the values of sensitive parameters, keeping the raw
// form of everything else so rules replayed by `simulate` still see it.
// A value that is itself a URL with a query (to=, next=, redirect_uri=)
// has that query redacted too.
func redactQuery(q string, words []string) string {
	return redactQueryDepth(q, words, 0)
}

// maxURLNesting bounds how deep redactQuery looks into URLs in values.
const maxURLNesting = 3

func redactQueryDepth(q string, words []string, depth int) string {
	if q == "" || len(words) == 0 {
		return q
	}
	parts := strings.Split(q, "&")
	changed := false
	for i, p := range parts {
		name, value, hasValue := strings.Cut(p, "=")
		if !hasValue {
			continue
		}
		// Decode twice so %2574oken style names are caught too.
		if containsAny(strings.ToLower(engine.Decode(engine.Decode(name))), words) {
			parts[i] = name + "=[redacted]"
			changed = true
			continue
		}
		if depth >= maxURLNesting {
			continue
		}
		v := engine.Decode(value)
		if !strings.Contains(v, "?") {
			continue
		}
		if r := redactURL(v, words, depth+1); r != v {
			parts[i] = name + "=" + url.QueryEscape(r)
			changed = true
		}
	}
	if !changed {
		return q
	}
	return strings.Join(parts, "&")
}

// redactURL redacts the query of a URL or path.
func redactURL(u string, words []string, depth int) string {
	base, q, ok := strings.Cut(u, "?")
	if !ok {
		return u
	}
	q, frag, hasFrag := strings.Cut(q, "#")
	out := base + "?" + redactQueryDepth(q, words, depth)
	if hasFrag {
		out += "#" + frag
	}
	return out
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// SecretHeaderWords: a header whose name contains one of these carries a
// secret, whatever events.redact_headers lists. So does one whose name ends
// in -key (Ocp-Apim-Subscription-Key, X-Functions-Key), but for the
// WebSocket handshake's.
var SecretHeaderWords = []string{"token", "secret", "password", "passwd", "apikey", "api-key", "api_key",
	"auth", "session", "credential", "signature",
	// An identity proxy's signed word on who signed in: Cf-Access-Jwt-Assertion,
	// X-Goog-Iap-Jwt-Assertion, X-Pomerium-Jwt-Assertion, X-Amzn-Oidc-Data.
	"jwt", "assertion", "oidc-data", "oidc_data",
	// A proxy's proof (proxy_proof, dashboard.proxy_proof), also while the
	// proxy sends it already and tempeh is not told of it yet.
	"-proof", "_proof"}

// urlHeader reports whether a header value is a URL or path, such as a
// Referer, whose query may carry what redactQuery hides.
func urlHeader(v string) bool {
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")
}

// truncate shortens s to at most n bytes, marking the cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…[truncated]"
}

// shortList keeps the first maxListItems entries, each cut to
// maxShortBytes. It copies: the request may still be in use.
func shortList(l []string) []string {
	if len(l) == 0 {
		return l
	}
	out := make([]string, 0, min(len(l), maxListItems))
	for _, s := range l[:min(len(l), maxListItems)] {
		out = append(out, truncate(s, maxShortBytes))
	}
	return out
}

// redacted bounds the names as well as the values: a request can carry
// thousands of empty headers, and the ring holds thousands of events.
func (l *Log) redacted(h map[string]string) map[string]string {
	out := make(map[string]string, min(len(h), maxHeaders+1))
	budget := maxHeaderBytes
	omitted := 0
	for k, v := range h {
		if len(out) >= maxHeaders || budget <= 0 {
			if k == "host" || k == "user-agent" { // what rules and people look at first
				out[k] = truncate(v, maxShortBytes)
				continue
			}
			omitted++
			continue
		}
		k = truncate(k, maxShortBytes)
		_, too := l.redactToo.Load(k)
		switch {
		case k == "cookie":
			v = cookieNames(v)
		case l.redact[k], too, containsAny(k, SecretHeaderWords), strings.HasSuffix(k, "-key") && k != "sec-websocket-key":
			v = "[redacted]"
		case urlHeader(v) && strings.Contains(v, "?"):
			v = redactURL(v, l.redactQuery, 0)
		}
		v = truncate(v, min(maxFieldBytes, max(budget, 0)))
		budget -= len(k) + len(v)
		out[k] = v
	}
	if omitted > 0 {
		out[omittedHeader] = strconv.Itoa(omitted)
	}
	return out
}

func cookieNames(v string) string {
	parts := strings.Split(v, ";")
	for i, p := range parts {
		name, _, _ := strings.Cut(strings.TrimSpace(p), "=")
		parts[i] = name + "=*"
	}
	return strings.Join(parts, "; ")
}

// Snapshot is the events in memory, newest first, as of now. The buffer
// is held only to copy the pointers: every request waits for it to record
// its decision, so what a reader does per event (a search, a summary, an
// analysis), with clients' fields of kilobytes and thousands of events,
// runs after it is let go. A kept event is never changed, only its slot
// replaced, so the events stay as they were; a reader must not change
// them either.
func (l *Log) Snapshot() []*Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := l.next
	if l.full {
		size = len(l.ring)
	}
	out := make([]*Event, size)
	for i := range out {
		out[i] = l.ring[(l.next-1-i+len(l.ring))%len(l.ring)]
	}
	return out
}

// Recent returns up to n newest events matching filter (nil: all).
func (l *Log) Recent(n int, filter func(*Event) bool) []Event {
	var out []Event
	for _, e := range l.Snapshot() {
		if len(out) >= n {
			break
		}
		if filter == nil || filter(e) {
			out = append(out, *e)
		}
	}
	return out
}

// Each calls fn for every event in memory, newest first, on a Snapshot:
// fn must not change the event.
func (l *Log) Each(fn func(*Event)) {
	for _, e := range l.Snapshot() {
		fn(e)
	}
}

// EachUntil is Each that stops once fn returns false: for a reader that
// needs only the newest.
func (l *Log) EachUntil(fn func(*Event) bool) {
	for _, e := range l.Snapshot() {
		if !fn(e) {
			return
		}
	}
}

// Page returns up to n events matching filter, newest first, starting after
// the event with request id before (from the newest when before is empty).
// total is the number of matching events in memory and offset the number
// of matching events newer than the page. A cursor that has left the ring
// buffer yields an empty page. filter runs on a Snapshot, so a search
// holds no request up however long it takes.
func (l *Log) Page(n int, before string, filter func(*Event) bool) (out []Event, offset, total int) {
	started := before == ""
	for _, e := range l.Snapshot() {
		match := filter == nil || filter(e)
		if match {
			total++
		}
		switch {
		case !started:
			if match {
				offset++
			}
			started = e.Request.ID == before
		case match && len(out) < n:
			out = append(out, *e)
		}
	}
	return out, offset, total
}

// Get finds an event by request id in the ring buffer.
func (l *Log) Get(id string) (Event, bool) {
	evs := l.Recent(len(l.ring), func(e *Event) bool { return e.Request.ID == id })
	if len(evs) == 0 {
		return Event{}, false
	}
	return evs[0], true
}

// keep puts an event into the ring buffer.
func (l *Log) keep(ev Event) {
	if l.Quiet == nil || !l.Quiet(&ev) {
		defer l.gen.Add(1)
	}
	e := ev
	l.mu.Lock()
	l.ring[l.next] = &e
	l.next = (l.next + 1) % len(l.ring)
	if l.next == 0 {
		l.full = true
	}
	l.mu.Unlock()
}

// ReadFile streams events from a JSONL file.
func ReadFile(path string, fn func(Event) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	line := 0
	for sc.Scan() {
		line++
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Gen is one more with every event the ring keeps, this worker's or
// another's: the dashboard's live stream says when it moved.
func (l *Log) Gen() uint64 {
	if l == nil {
		return 0
	}
	return l.gen.Load()
}
