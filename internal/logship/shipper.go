package logship

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// Shipper fans records out to the configured outputs. A nil *Shipper is
// valid and ships nothing.
type Shipper struct {
	outputs  []*output
	minLevel slog.Level // lowest app level any output wants
	events   bool       // some output wants decision events
	closing  sync.Once
}

// New starts the outputs (after Prepare). console is where tempeh's own log
// goes (stderr); delivery problems are reported there only. It returns nil
// when no outputs are configured.
func New(outs []Output, console slog.Handler) (*Shipper, error) {
	if len(outs) == 0 {
		return nil, nil
	}
	s := &Shipper{minLevel: slog.LevelError + 1}
	internal := slog.New(console)
	for i := range outs {
		o, err := start(outs[i], internal)
		if err != nil {
			s.Close(context.Background())
			return nil, fmt.Errorf("logging output %s: %w", outs[i].Name, err)
		}
		s.outputs = append(s.outputs, o)
		if o.streams[StreamApp] {
			s.minLevel = min(s.minLevel, o.minLevel)
		}
		if o.streams[StreamAudit] {
			// The stream is only known once the record's attributes are
			// read, after slog's level check: let audit records (info and
			// up) through even when the console and app levels are higher.
			s.minLevel = min(s.minLevel, slog.LevelInfo)
		}
		s.events = s.events || o.streams[StreamEvents]
	}
	return s, nil
}

func start(opt Output, log *slog.Logger) (*output, error) {
	u, err := url.Parse(opt.URL)
	if err != nil {
		return nil, err
	}
	o := &output{opt: opt, url: u, streams: map[string]bool{}, log: log,
		queue: make(chan *Record, opt.Queue), stop: make(chan struct{}), quit: make(chan struct{}),
		done: make(chan struct{})}
	for _, st := range opt.Streams {
		o.streams[st] = true
	}
	o.minLevel, _ = ParseLevel(opt.Level)
	if opt.SpoolMB > 0 {
		if opt.SpoolDir == "" {
			return nil, fmt.Errorf("spool_mb needs a directory (logging.spool_dir)")
		}
		if o.sp, err = openSpool(opt.SpoolDir, int64(opt.SpoolMB)<<20); err != nil {
			return nil, fmt.Errorf("spool: %w", err)
		}
		o.pumped = make(chan struct{})
	}

	var encode encodeFunc
	switch opt.Type {
	case "syslog":
		e, err := newSyslogEncoder(&opt)
		if err != nil {
			return nil, err
		}
		encode = e.encode
	case "gelf":
		encode = newGELFEncoder(&opt).encode
	case "json":
		encode = func(r *Record) []byte { return r.appendJSON(nil) }
	}

	var tlsCfg *tls.Config
	if u.Scheme == "tls" || u.Scheme == "https" {
		if tlsCfg, err = tlsConfig(opt.TLS, u.Hostname()); err != nil {
			return nil, err
		}
		tlsCfg = tlslink.Config(tlslink.Logs, u.Host, tlsCfg)
	}

	var run func()
	switch u.Scheme {
	case "tcp", "tls":
		frame := newlineFraming
		switch {
		case opt.Type == "gelf":
			frame = nulFraming
		case opt.Type == "syslog" && opt.Framing == "octet-counting":
			frame = octetCounting
		}
		d := &net.Dialer{KeepAlive: 30 * time.Second}
		dial := func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", u.Host) }
		if u.Scheme == "tls" {
			td := &tls.Dialer{NetDialer: d, Config: tlsCfg}
			dial = func(ctx context.Context) (net.Conn, error) { return td.DialContext(ctx, "tcp", u.Host) }
		}
		run = (&streamSender{o: o, dial: dial, encode: encode, frame: frame}).run
	case "udp", "unix":
		network, addr := "udp", u.Host
		if u.Scheme == "unix" {
			network, addr = "unixgram", u.Path
		}
		packets := func(r *Record) ([][]byte, error) {
			msg := encode(r)
			if len(msg) > opt.MaxSize { // syslog/json: one packet, so shorten
				msg = encode(r.shrunk(256))
				if len(msg) > opt.MaxSize {
					msg = msg[:opt.MaxSize]
				}
			}
			return [][]byte{msg}, nil
		}
		if opt.Type == "gelf" {
			packets = func(r *Record) ([][]byte, error) {
				return gelfPackets(encode(r), opt.Compress, opt.ChunkSize)
			}
		}
		run = (&datagramSender{o: o, network: network, addr: addr, packets: packets}).run
	case "http", "https":
		headers, err := resolveHeaders(opt.Headers)
		if err != nil {
			return nil, err
		}
		h := &httpSender{o: o, client: newHTTPClient(tlsCfg, opt.Timeout), url: u.String(), headers: headers}
		switch opt.Type {
		case "loki":
			if u.Path == "" || u.Path == "/" {
				h.url = strings.TrimSuffix(u.String(), "/") + "/loki/api/v1/push"
			}
			if opt.Tenant != "" {
				headers.Set("X-Scope-OrgID", opt.Tenant)
			}
			h.body = func(rs []*Record) []byte { return lokiBody(rs, opt.Labels) }
			h.ctype = "application/json"
		case "gelf":
			h.body = func(rs []*Record) []byte { return encode(rs[0]) }
			h.ctype = "application/json"
		default:
			h.body = ndjson
			h.ctype = "application/x-ndjson"
		}
		run = h.run
	}
	if o.sp != nil {
		go o.pump()
	}
	go run()
	return o, nil
}

// Handler returns a slog handler that writes to console and ships what the
// outputs want. With a nil Shipper it is console itself.
func (s *Shipper) Handler(console slog.Handler) slog.Handler {
	if s == nil {
		return console
	}
	return &handler{base: console, s: s}
}

func (s *Shipper) wants(stream string, l slog.Level) bool {
	for _, o := range s.outputs {
		if o.wants(stream, l) {
			return true
		}
	}
	return false
}

func (s *Shipper) ship(r *Record) {
	for _, o := range s.outputs {
		if o.wants(r.Stream, r.Level) {
			o.enqueue(r)
		}
	}
}

// Event ships a decision to the outputs whose filter selects it. It is
// called for every request, so it does nothing unless one does.
func (s *Shipper) Event(ev *events.Event) {
	if s == nil || !s.events {
		return
	}
	var made [2][2]*Record // by include_headers and include_event
	for _, o := range s.outputs {
		if !o.streams[StreamEvents] || !eventWanted(o.opt.Events, ev) {
			continue
		}
		h, f := b2i(o.opt.IncludeHeaders), b2i(o.opt.IncludeEvent)
		if made[h][f] == nil {
			made[h][f] = eventRecord(ev, o.opt.IncludeHeaders, o.opt.IncludeEvent)
		}
		o.enqueue(made[h][f])
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Close delivers what is queued, waiting until ctx is done at most.
func (s *Shipper) Close(ctx context.Context) {
	if s == nil {
		return
	}
	s.closing.Do(func() {
		for _, o := range s.outputs {
			close(o.stop)
		}
	})
	for _, o := range s.outputs {
		select {
		case <-o.done:
		case <-ctx.Done():
			select {
			case <-o.quit:
			default:
				close(o.quit)
			}
			<-o.done
		}
		// What was not delivered stays on disk for the next start.
		if o.sp != nil {
			<-o.pumped
			if err := o.sp.close(); err != nil {
				o.log.Warn("log output spool: closing", "output", o.opt.Name, "err", err)
			}
		}
	}
}

// WriteMetrics renders per-output counters in the Prometheus text format.
func (s *Shipper) WriteMetrics(w io.Writer) {
	if s == nil {
		return
	}
	bw := bufio.NewWriter(w)
	defer bw.Flush()
	fmt.Fprintln(bw, "# HELP tempeh_log_records_total Records per log output and outcome (sent, failed, dropped: queue or spool full).")
	fmt.Fprintln(bw, "# TYPE tempeh_log_records_total counter")
	for _, o := range s.outputs {
		fmt.Fprintf(bw, "tempeh_log_records_total{output=%q,type=%q,result=\"sent\"} %d\n", o.opt.Name, o.opt.Type, o.sent.Load())
		fmt.Fprintf(bw, "tempeh_log_records_total{output=%q,type=%q,result=\"failed\"} %d\n", o.opt.Name, o.opt.Type, o.failed.Load())
		fmt.Fprintf(bw, "tempeh_log_records_total{output=%q,type=%q,result=\"dropped\"} %d\n", o.opt.Name, o.opt.Type, o.dropped.Load())
	}
	fmt.Fprintln(bw, "# HELP tempeh_log_spool_records Records a log output's spool holds that were not delivered yet.")
	fmt.Fprintln(bw, "# TYPE tempeh_log_spool_records gauge")
	for _, o := range s.outputs {
		if o.sp != nil {
			n, _ := o.sp.pending()
			fmt.Fprintf(bw, "tempeh_log_spool_records{output=%q,type=%q} %d\n", o.opt.Name, o.opt.Type, n)
		}
	}
	fmt.Fprintln(bw, "# HELP tempeh_log_spool_bytes Bytes a log output's spool takes on disk.")
	fmt.Fprintln(bw, "# TYPE tempeh_log_spool_bytes gauge")
	for _, o := range s.outputs {
		if o.sp != nil {
			_, b := o.sp.pending()
			fmt.Fprintf(bw, "tempeh_log_spool_bytes{output=%q,type=%q} %d\n", o.opt.Name, o.opt.Type, b)
		}
	}
	fmt.Fprintln(bw, "# HELP tempeh_log_output_up Whether the last delivery to a log output succeeded.")
	fmt.Fprintln(bw, "# TYPE tempeh_log_output_up gauge")
	for _, o := range s.outputs {
		up := 0
		if o.up.Load() {
			up = 1
		}
		fmt.Fprintf(bw, "tempeh_log_output_up{output=%q,type=%q} %d\n", o.opt.Name, o.opt.Type, up)
	}
}
