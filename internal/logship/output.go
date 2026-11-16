package logship

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Output configures one destination.
type Output struct {
	Name string `yaml:"name"` // metrics label and log name; default: the type
	// Type is syslog, gelf, json or loki.
	Type string `yaml:"type"`
	// URL selects the transport:
	//   syslog: udp://host:514, tcp://host:514, tls://host:6514, unix:///dev/log
	//   gelf:   udp://host:12201, tcp://host:12201, tls://..., http(s)://host:12201/gelf
	//   json:   udp://..., tcp://..., tls://..., http(s)://... (NDJSON batches)
	//   loki:   http(s)://loki:3100 (/loki/api/v1/push is added if no path is given)
	URL string `yaml:"url"`

	Streams []string `yaml:"streams"` // events, audit, app; default all three
	Events  string   `yaml:"events"`  // notable (default), blocked or all
	Level   string   `yaml:"level"`   // minimum level of app records (default info)
	// IncludeHeaders adds the (redacted) request headers to event records.
	IncludeHeaders bool `yaml:"include_headers"`
	// IncludeEvent (gelf, json, loki) adds the whole decision, as the event
	// log holds it, as full_message (GELF's, and a field of that name in a
	// JSON line): the dashboard can then show a decision it reads back
	// (events.history) with its trace.
	IncludeEvent bool `yaml:"include_event"`

	// syslog
	Format   string `yaml:"format"`   // rfc5424 (default) or rfc3164
	Framing  string `yaml:"framing"`  // tcp/tls: octet-counting (default for rfc5424) or newline
	Facility string `yaml:"facility"` // default local0
	AppName  string `yaml:"app_name"` // default tempeh
	Hostname string `yaml:"hostname"` // default the host name (also GELF "host")
	CEE      bool   `yaml:"cee"`      // prefix the JSON with "@cee: " (rsyslog mmjsonparse)
	MaxSize  int    `yaml:"max_size"` // UDP: longer messages are shortened (default 8192)

	// gelf over UDP
	Compress  string `yaml:"compress"`   // gzip (default), zlib or none
	ChunkSize int    `yaml:"chunk_size"` // default 1420 (fits a 1500-byte MTU)

	// HTTP transports (json over http, gelf over http, loki)
	// Header values may be "env:NAME" or "file:/path" to keep secrets out
	// of the config file.
	Headers   map[string]string `yaml:"headers"`
	Labels    map[string]string `yaml:"labels"` // loki: static labels, e.g. {env: prod}
	Tenant    string            `yaml:"tenant"` // loki: X-Scope-OrgID
	BatchSize int               `yaml:"batch_size"`
	BatchWait time.Duration     `yaml:"batch_wait"`

	TLS     TLSOptions    `yaml:"tls"`     // tls:// and https://
	Queue   int           `yaml:"queue"`   // records buffered while the destination is slow or down
	Timeout time.Duration `yaml:"timeout"` // per write or HTTP request

	// SpoolMB keeps the records on disk, up to this many MB, until they
	// were delivered: an outage or a restart loses nothing until it is
	// full, and then the oldest. 0: only the queue in memory.
	SpoolMB int `yaml:"spool_mb"`
	// SpoolDir is where (logging.spool_dir/<node>/<name>, set by config).
	SpoolDir string `yaml:"-"`
}

// TLSOptions configure TLS transports. The system roots are used unless
// CA is set; Cert and Key enable client certificates (mutual TLS).
type TLSOptions struct {
	CA         string `yaml:"ca"`
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	ServerName string `yaml:"server_name"`
}

var (
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	labelRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	schemes = map[string][]string{
		"syslog": {"udp", "tcp", "tls", "unix"},
		"gelf":   {"udp", "tcp", "tls", "http", "https"},
		"json":   {"udp", "tcp", "tls", "http", "https"},
		"loki":   {"http", "https"},
	}
)

// Prepare validates the outputs and fills in defaults. It does not connect
// anywhere and does not read header secrets.
func Prepare(outs []Output) error {
	seen := map[string]bool{}
	for i := range outs {
		o := &outs[i]
		allowed, ok := schemes[o.Type]
		if !ok {
			return fmt.Errorf("logging.outputs[%d]: type must be syslog, gelf, json or loki, got %q", i, o.Type)
		}
		if o.Name == "" {
			o.Name = o.Type
			for n := 2; seen[o.Name]; n++ {
				o.Name = fmt.Sprintf("%s-%d", o.Type, n)
			}
		}
		where := fmt.Sprintf("logging.outputs[%s]", o.Name)
		if !nameRe.MatchString(o.Name) {
			return fmt.Errorf("%s: name may only contain letters, digits, '.', '_' and '-'", where)
		}
		if seen[o.Name] {
			return fmt.Errorf("%s: duplicate name", where)
		}
		seen[o.Name] = true
		u, err := url.Parse(o.URL)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%s: invalid url %q", where, o.URL)
		}
		if !slices.Contains(allowed, u.Scheme) {
			return fmt.Errorf("%s: %s outputs support %s, not %q", where, o.Type, strings.Join(allowed, ", "), u.Scheme)
		}
		if u.Scheme == "unix" {
			if u.Path == "" {
				return fmt.Errorf("%s: unix url needs a socket path, e.g. unix:///dev/log", where)
			}
		} else if u.Host == "" || (u.Port() == "" && u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("%s: url needs host:port", where)
		}
		if u.User != nil && u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("%s: credentials in the url only work for http(s)", where)
		}
		if len(o.Streams) == 0 {
			o.Streams = []string{StreamEvents, StreamAudit, StreamApp}
		}
		for _, s := range o.Streams {
			if s != StreamEvents && s != StreamAudit && s != StreamApp {
				return fmt.Errorf("%s: unknown stream %q (events, audit, app)", where, s)
			}
		}
		if o.IncludeEvent && o.Type == "syslog" {
			return fmt.Errorf("%s: include_event is for gelf, json and loki outputs (it fills full_message)", where)
		}
		switch o.Events {
		case "":
			o.Events = EventsNotable
		case EventsNotable, EventsBlocked, EventsAll:
		default:
			return fmt.Errorf("%s: events must be notable, blocked or all", where)
		}
		if _, err := ParseLevel(o.Level); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		switch o.Format {
		case "":
			o.Format = "rfc5424"
		case "rfc5424", "rfc3164":
		default:
			return fmt.Errorf("%s: format must be rfc5424 or rfc3164", where)
		}
		switch o.Framing {
		case "":
			o.Framing = "octet-counting"
			if o.Format == "rfc3164" {
				o.Framing = "newline"
			}
		case "octet-counting", "newline":
		default:
			return fmt.Errorf("%s: framing must be octet-counting or newline", where)
		}
		if o.Facility == "" {
			o.Facility = "local0"
		}
		if _, ok := facilities[o.Facility]; !ok {
			return fmt.Errorf("%s: unknown facility %q", where, o.Facility)
		}
		if o.AppName == "" {
			o.AppName = "tempeh"
		}
		if o.MaxSize <= 0 {
			o.MaxSize = 8192
		}
		switch o.Compress {
		case "":
			o.Compress = "gzip"
		case "gzip", "zlib", "none":
		default:
			return fmt.Errorf("%s: compress must be gzip, zlib or none", where)
		}
		if o.ChunkSize == 0 {
			o.ChunkSize = 1420
		}
		if o.ChunkSize < 512 || o.ChunkSize > 65000 {
			return fmt.Errorf("%s: chunk_size must be between 512 and 65000", where)
		}
		for k := range o.Labels {
			if !labelRe.MatchString(k) {
				return fmt.Errorf("%s: invalid label name %q", where, k)
			}
		}
		for k, v := range o.Headers {
			if strings.ContainsAny(k+v, "\r\n") {
				return fmt.Errorf("%s: header %q contains a line break", where, k)
			}
		}
		if o.BatchSize <= 0 {
			o.BatchSize = 500
		}
		if o.Type == "gelf" {
			o.BatchSize = 1 // a GELF HTTP input takes one message per request
		}
		if o.BatchWait <= 0 {
			o.BatchWait = time.Second
		}
		if o.Queue <= 0 {
			o.Queue = 10000
		}
		if o.Timeout <= 0 {
			o.Timeout = 10 * time.Second
		}
		if (o.TLS.Cert == "") != (o.TLS.Key == "") {
			return fmt.Errorf("%s: tls.cert and tls.key go together", where)
		}
		if o.SpoolMB < 0 || o.SpoolMB > 1<<20 {
			return fmt.Errorf("%s: spool_mb must be between 0 (no spool) and 1048576", where)
		}
	}
	return nil
}

// output is one running destination.
type output struct {
	opt      Output
	url      *url.URL
	streams  map[string]bool
	minLevel slog.Level

	queue chan *Record  // never closed, so a late log call cannot panic
	stop  chan struct{} // closed at shutdown: deliver what is queued, then exit
	quit  chan struct{} // closed when shutdown stops waiting: exit now
	done  chan struct{}
	log   *slog.Logger // console only: never shipped, so errors cannot loop

	// With a spool, the pump moves the queue to disk and the sender reads
	// from there; pumped is closed when the pump has written its last.
	sp        *spool
	pumped    chan struct{}
	spoolDown atomic.Bool // writing to the spool failed (logged once)

	sent, failed, dropped atomic.Uint64
	lastErr               lastError
	up                    atomic.Bool
	down                  atomic.Bool // the last delivery failed (for logging state changes once)
}

func (o *output) wants(stream string, l slog.Level) bool {
	return o.streams[stream] && (stream != StreamApp || l >= o.minLevel)
}

// pump writes the queue to the spool, a batch whenever the queue runs dry,
// until shutdown; then what is still queued.
func (o *output) pump() {
	defer close(o.pumped)
	var buf []byte
	n := 0
	write := func() {
		if n == 0 {
			return
		}
		dropped, err := o.sp.append(buf, n)
		o.dropped.Add(dropped)
		if err != nil {
			o.dropped.Add(uint64(n))
			if !o.spoolDown.Swap(true) {
				o.log.Error("log output spool: cannot write; records are dropped", "output", o.opt.Name, "dir", o.sp.dir, "err", err)
			}
		} else if o.spoolDown.Swap(false) {
			o.log.Info("log output spool: writing again", "output", o.opt.Name)
		}
		buf, n = buf[:0], 0
	}
	for {
		select {
		case r := <-o.queue:
			buf = append(r.appendJSON(buf), '\n')
			n++
			if len(o.queue) == 0 || len(buf) > 256<<10 {
				write()
			}
		case <-o.stop:
			for {
				select {
				case r := <-o.queue:
					buf = append(r.appendJSON(buf), '\n')
					n++
					if len(buf) > 256<<10 {
						write()
					}
				default:
					write()
					return
				}
			}
		}
	}
}

func (o *output) enqueue(r *Record) {
	select {
	case o.queue <- r:
	default:
		o.dropped.Add(1)
	}
}

// delivered says the n records handed out last arrived.
func (o *output) delivered(n int) {
	o.sent.Add(uint64(n))
	if o.sp != nil {
		o.sp.ack(n)
	}
	o.up.Store(true)
	if o.down.Swap(false) {
		o.log.Info("log output recovered", "output", o.opt.Name)
	}
}

// gaveUp says the n records handed out last cannot be delivered at all
// (the destination refused them, or they do not fit): a spool forgets
// them too, or they would block the rest.
func (o *output) gaveUp(n int, err error) {
	o.failed.Add(uint64(n))
	if o.sp != nil {
		o.sp.ack(n)
	}
	o.failing(err)
}

// retry says delivering the n records handed out last failed for now.
// Without a spool they are lost; a spool hands them out again.
func (o *output) retry(n int, err error) {
	if o.sp != nil {
		o.sp.rewind()
	} else {
		o.failed.Add(uint64(n))
	}
	o.failing(err)
}

// settle is delivered or retry, by err.
func (o *output) settle(n int, err error) {
	if err == nil {
		o.delivered(n)
	} else {
		o.retry(n, err)
	}
}

// failing logs only when the state changes, so an unreachable destination
// produces two lines, not one per record.
func (o *output) failing(err error) {
	err = scrubbed(err) // the status and the log show no credentials or query
	o.up.Store(false)
	o.lastErr.set(err)
	if !o.down.Swap(true) {
		what := "records are dropped until it recovers"
		if o.sp != nil {
			what = "records wait in the spool until it recovers"
		}
		o.log.Warn("log output failing; "+what, "output", o.opt.Name,
			"url", o.shownURL(), "err", err)
	}
}

// idle reports that nothing waits to be handed out: time to flush.
func (o *output) idle() bool {
	return len(o.queue) == 0 && (o.sp == nil || o.sp.unread() == 0)
}

// quitting reports that shutdown stopped waiting.
func (o *output) quitting() bool {
	select {
	case <-o.quit:
		return true
	default:
		return false
	}
}

// poll returns another record for a batch, waiting until timeout at most;
// false at the timeout or at shutdown.
func (o *output) poll(timeout <-chan time.Time) (*Record, bool) {
	if o.sp != nil {
		return o.fromSpool(timeout)
	}
	select {
	case r := <-o.queue:
		return r, true
	case <-o.stop:
	case <-timeout:
	case <-o.quit:
	}
	return nil, false
}

// fromSpool hands out the next spooled record, waiting for one until
// timeout (never with nil); false at the timeout, at shutdown once the
// spool is drained, or when shutdown stops waiting.
func (o *output) fromSpool(timeout <-chan time.Time) (*Record, bool) {
	for {
		if o.quitting() {
			return nil, false
		}
		if r, ok := o.sp.take(); ok {
			return r, true
		}
		select {
		case <-o.sp.wake:
		case <-o.pumped: // nothing more comes
			return o.sp.take()
		case <-timeout:
			return nil, false
		case <-o.quit:
			return nil, false
		}
	}
}

// next returns the next queued record. After stop it drains the queue and
// then reports false; after quit it reports false at once.
func (o *output) next() (*Record, bool) {
	if o.sp != nil {
		return o.fromSpool(nil)
	}
	select {
	case <-o.quit:
		return nil, false
	default:
	}
	select {
	case r := <-o.queue:
		return r, true
	case <-o.stop:
		select {
		case r := <-o.queue:
			return r, true
		default:
			return nil, false
		}
	case <-o.quit:
		return nil, false
	}
}

// wait sleeps for d unless shutdown abandons delivery first.
func (o *output) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-o.quit:
		return false
	}
}

func tlsConfig(t TLSOptions, host string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.ServerName}
	if c.ServerName == "" {
		c.ServerName = host
	}
	if t.CA != "" {
		pem, err := os.ReadFile(t.CA)
		if err != nil {
			return nil, err
		}
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("tls.ca: no certificates found")
		}
	}
	if t.Cert != "" {
		cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			return nil, err
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return c, nil
}

// resolveSecret reads "env:NAME" and "file:/path" values.
func resolveSecret(v string) (string, error) {
	switch {
	case strings.HasPrefix(v, "env:"):
		name := strings.TrimPrefix(v, "env:")
		s, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return s, nil
	case strings.HasPrefix(v, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(v, "file:"))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return v, nil
}
