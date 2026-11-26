package logship

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

var t0 = time.Date(2026, 10, 25, 13, 37, 42, 123456000, time.UTC)

func newShipper(t *testing.T, outs ...Output) *Shipper {
	t.Helper()
	if err := Prepare(outs); err != nil {
		t.Fatal(err)
	}
	s, err := New(outs, slog.NewTextHandler(io.Discard, nil))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func closeShipper(s *Shipper) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.Close(ctx)
}

func blockedEvent(path string) *events.Event {
	ev := &events.Event{DurationMS: 0.4}
	ev.Request = engine.Request{ID: "abc123", Time: t0, ClientIP: "198.51.100.7", Method: "GET", Scheme: "https",
		Host: "example.com", Path: path, Proto: "HTTP/2.0", Headers: map[string]string{"user-agent": "curl/8.5"}}
	ev.Request.TLS = engine.TLSInfo{Present: true, JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", Version: "1.3"}
	ev.Request.Client = engine.ClientInfo{Category: "tool", UAFamily: "curl", Penalty: 25, Rate1m: 3}
	ev.Decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock, Score: 90,
		Reason: "sensitive-files", Matches: []engine.Match{{Rule: "sensitive-files", Source: "policy", Action: engine.ActionBlock}}}
	return ev
}

func TestSyslogRFC5424(t *testing.T) {
	o := Output{Type: "syslog", URL: "udp://127.0.0.1:514", Hostname: "edge-1"}
	if err := Prepare([]Output{o}); err != nil {
		t.Fatal(err)
	}
	o.Facility, o.AppName = "local0", "tempeh"
	e, err := newSyslogEncoder(&o)
	if err != nil {
		t.Fatal(err)
	}
	e.pid = "42"
	got := string(e.encode(&Record{Time: t0, Stream: StreamAudit, Level: slog.LevelInfo, Message: "ban added",
		Fields: []Field{{"value", "203.0.113.9"}}}))
	want := `<134>1 2026-10-25T13:37:42.123456Z edge-1 tempeh 42 audit - {"time":"2026-10-25T13:37:42.123456Z","stream":"audit","level":"info","msg":"ban added","value":"203.0.113.9"}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestSyslogRFC3164AndCEE(t *testing.T) {
	o := Output{Type: "syslog", URL: "udp://127.0.0.1:514", Format: "rfc3164", Facility: "daemon",
		Hostname: "edge 1\n", AppName: "tempeh", CEE: true}
	e, err := newSyslogEncoder(&o)
	if err != nil {
		t.Fatal(err)
	}
	e.pid = "42"
	got := string(e.encode(&Record{Time: t0, Stream: StreamApp, Level: slog.LevelError, Message: "x"}))
	// daemon(3)*8 + err(3); spaces and newlines are removed from the host.
	if !strings.HasPrefix(got, `<27>Oct 25 13:37:42 edge1 tempeh[42]: @cee: {"time":`) {
		t.Errorf("got %s", got)
	}
}

// Client-controlled values must never break a record into two: JSON
// escaping removes newlines, NULs and other control characters.
func TestLogInjection(t *testing.T) {
	ev := blockedEvent("/x\n<13>1 2026-01-01T00:00:00Z evil tempeh - audit - {\"msg\":\"forged\"}\x00\r")
	r := eventRecord(ev, true, false)
	o := Output{Type: "syslog", URL: "udp://127.0.0.1:514", Facility: "local0", AppName: "tempeh"}
	e, _ := newSyslogEncoder(&o)
	for name, b := range map[string][]byte{
		"syslog": e.encode(r),
		"gelf":   newGELFEncoder(&o).encode(r),
		"json":   r.appendJSON(nil),
	} {
		if bytes.ContainsAny(b, "\n\r\x00") {
			t.Errorf("%s: control character in output: %q", name, b)
		}
		if name != "syslog" && !json.Valid(b) {
			t.Errorf("%s: invalid JSON: %s", name, b)
		}
	}
}

func TestSyslogOverTCPOctetCounting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 10)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(c)
		for {
			n, err := br.ReadString(' ')
			if err != nil {
				return
			}
			size, _ := strconv.Atoi(strings.TrimSpace(n))
			msg := make([]byte, size)
			if _, err := io.ReadFull(br, msg); err != nil {
				return
			}
			got <- string(msg)
		}
	}()
	s := newShipper(t, Output{Type: "syslog", URL: "tcp://" + ln.Addr().String(), Hostname: "h"})
	log := slog.New(s.Handler(slog.NewTextHandler(io.Discard, nil)))
	log.Info("rules loaded", "policies", 15)
	log.Info("ban added", StreamKey, StreamAudit, "id", "b1")
	s.Event(blockedEvent("/.env"))
	s.Event(&events.Event{Decision: engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow}}) // clean: not notable
	want := []*regexp.Regexp{
		regexp.MustCompile(`^<134>1 \S+ h tempeh \d+ app - \{.*"msg":"rules loaded","policies":15\}$`),
		regexp.MustCompile(`^<134>1 \S+ h tempeh \d+ audit - \{.*"msg":"ban added","id":"b1"\}$`),
		regexp.MustCompile(`^<132>1 \S+ h tempeh \d+ events - \{.*"msg":"block GET example.com/.env score=90 rules=sensitive-files".*"client_ip":"198.51.100.7".*\}$`),
	}
	for i, re := range want {
		select {
		case m := <-got:
			if !re.MatchString(m) {
				t.Errorf("message %d: %s", i, m)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("message %d not received", i)
		}
	}
	closeShipper(s)
	select {
	case m := <-got:
		t.Errorf("unexpected message %s", m)
	default:
	}
	if v := s.outputs[0].sent.Load(); v != 3 {
		t.Errorf("sent = %d", v)
	}
}

// A destination that goes away and comes back: tempeh reconnects.
func TestStreamReconnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	lines := make(chan string, 100)
	serve := func(ln net.Listener, once bool) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					lines <- sc.Text()
					if once {
						c.Close()
						return
					}
				}
			}()
		}
	}
	go serve(ln, true) // drops the connection after the first line
	s := newShipper(t, Output{Type: "json", URL: "tcp://" + addr, Streams: []string{StreamApp}})
	defer closeShipper(s)
	log := slog.New(s.Handler(slog.NewTextHandler(io.Discard, nil)))
	log.Info("first")
	if l := <-lines; !strings.Contains(l, `"msg":"first"`) {
		t.Fatalf("got %s", l)
	}
	ln.Close()
	// Writes to the dead connection fail (possibly only on the second
	// write); keep logging until tempeh notices, then bring it back.
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skip("port reuse not possible here:", err)
	}
	defer ln2.Close()
	go serve(ln2, false)
	deadline := time.After(10 * time.Second)
	for i := 0; ; i++ {
		log.Info("again", "n", i)
		select {
		case l := <-lines:
			if strings.Contains(l, `"msg":"again"`) {
				return
			}
		case <-time.After(200 * time.Millisecond):
		case <-deadline:
			t.Fatal("never reconnected")
		}
	}
}

func TestGELFUDPChunked(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := newShipper(t, Output{Type: "gelf", URL: "udp://" + pc.LocalAddr().String(), ChunkSize: 512,
		Hostname: "edge-1", IncludeHeaders: true})
	defer closeShipper(s)
	noise := make([]byte, 1500)
	crand.Read(noise)
	ev := blockedEvent("/" + hex.EncodeToString(noise)) // incompressible enough to need chunks
	s.Event(ev)

	chunks := map[int][]byte{}
	count := 0
	buf := make([]byte, 65536)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for count == 0 || len(chunks) < count {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		p := buf[:n]
		if len(p) > 512 {
			t.Fatalf("packet of %d bytes exceeds chunk_size", len(p))
		}
		if p[0] != 0x1e || p[1] != 0x0f {
			t.Fatalf("expected a chunked message, got %x", p[:2])
		}
		chunks[int(p[10])] = append([]byte(nil), p[12:]...)
		count = int(p[11])
	}
	var msg []byte
	for i := 0; i < count; i++ {
		msg = append(msg, chunks[i]...)
	}
	zr, err := gzip.NewReader(bytes.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["version"] != "1.1" || m["host"] != "edge-1" || m["level"] != 4.0 || m["_action"] != "block" ||
		m["_client_ip"] != "198.51.100.7" || m["_rules"] != "sensitive-files" || m["_stream"] != "events" {
		t.Errorf("unexpected GELF message: %v", m)
	}
	if _, ok := m["_headers"].(string); !ok {
		t.Errorf("headers should be a JSON string field: %v", m["_headers"])
	}
	for k := range m {
		if k == "_id" || (!strings.HasPrefix(k, "_") && k != "version" && k != "host" && k != "short_message" &&
			k != "timestamp" && k != "level") {
			t.Errorf("invalid GELF field %q", k)
		}
	}
}

func TestGELFTCPNulDelimited(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 2)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(c)
		for {
			b, err := br.ReadBytes(0)
			if err != nil {
				return
			}
			got <- b[:len(b)-1]
		}
	}()
	s := newShipper(t, Output{Type: "gelf", URL: "tcp://" + ln.Addr().String()})
	defer closeShipper(s)
	slog.New(s.Handler(slog.NewTextHandler(io.Discard, nil))).Warn("upstream error", "err", io.EOF)
	select {
	case b := <-got:
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		if m["short_message"] != "upstream error" || m["_err"] != "EOF" || m["level"] != 4.0 {
			t.Errorf("got %v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing received")
	}
}

func TestJSONOverHTTPWithHeaderSecret(t *testing.T) {
	t.Setenv("TEST_LOG_TOKEN", "s3cret")
	var mu sync.Mutex
	var lines []string
	var auth, ctype string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		auth, ctype = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		lines = append(lines, strings.Split(strings.TrimSpace(string(b)), "\n")...)
	}))
	defer srv.Close()
	s := newShipper(t, Output{Type: "json", URL: srv.URL + "/ingest", Events: EventsAll,
		Headers: map[string]string{"Authorization": "env:TEST_LOG_TOKEN"}, BatchWait: 50 * time.Millisecond})
	for i := 0; i < 5; i++ {
		s.Event(blockedEvent("/p" + strconv.Itoa(i)))
	}
	closeShipper(s)
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 5 || auth != "s3cret" || ctype != "application/x-ndjson" {
		t.Fatalf("lines=%d auth=%q ctype=%q", len(lines), auth, ctype)
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("invalid line %s", l)
		}
	}
}

func TestLokiPush(t *testing.T) {
	type push struct {
		Streams []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"streams"`
	}
	got := make(chan push, 4)
	var path, tenant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, tenant = r.URL.Path, r.Header.Get("X-Scope-OrgID")
		var p push
		json.NewDecoder(r.Body).Decode(&p)
		got <- p
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	s := newShipper(t, Output{Type: "loki", URL: srv.URL, Tenant: "team-a", Labels: map[string]string{"env": "prod", "stream": "x"},
		BatchWait: time.Hour, BatchSize: 3})
	defer closeShipper(s)
	log := slog.New(s.Handler(slog.NewTextHandler(io.Discard, nil)))
	s.Event(blockedEvent("/a"))
	s.Event(blockedEvent("/b"))
	log.Info("reloaded")
	p := <-got
	if path != "/loki/api/v1/push" || tenant != "team-a" {
		t.Errorf("path=%s tenant=%s", path, tenant)
	}
	if len(p.Streams) != 2 {
		t.Fatalf("streams: %+v", p.Streams)
	}
	ev, app := p.Streams[0], p.Streams[1]
	if ev.Stream["stream"] != "events" || ev.Stream["action"] != "block" || ev.Stream["env"] != "prod" || len(ev.Values) != 2 {
		t.Errorf("events stream: %+v", ev)
	}
	if app.Stream["stream"] != "app" || app.Stream["level"] != "info" || len(app.Values) != 1 {
		t.Errorf("app stream: %+v", app)
	}
	if _, err := strconv.ParseInt(ev.Values[0][0], 10, 64); err != nil || !json.Valid([]byte(ev.Values[0][1])) {
		t.Errorf("value: %v", ev.Values[0])
	}
}

func TestHTTPDoesNotFollowRedirects(t *testing.T) {
	var hits sync.Map
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store("other", r.Header.Get("Authorization"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	s := newShipper(t, Output{Type: "json", URL: srv.URL, Headers: map[string]string{"Authorization": "Bearer x"},
		BatchWait: 10 * time.Millisecond})
	s.Event(blockedEvent("/"))
	closeShipper(s)
	if _, ok := hits.Load("other"); ok {
		t.Error("redirect was followed with the credentials")
	}
	if s.outputs[0].failed.Load() != 1 {
		t.Errorf("failed = %d", s.outputs[0].failed.Load())
	}
}

func TestFiltersAndLevels(t *testing.T) {
	notable := blockedEvent("/")
	notable.Decision = engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionBlock}
	clean := &events.Event{Decision: engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow}}
	tarpit := blockedEvent("/")
	tarpit.Decision.Action = engine.ActionTarpit
	cases := []struct {
		filter string
		ev     *events.Event
		want   bool
	}{
		{EventsNotable, notable, true}, {EventsNotable, clean, false}, {EventsBlocked, notable, false},
		{EventsBlocked, tarpit, true}, {EventsAll, clean, true},
	}
	for _, c := range cases {
		if got := eventWanted(c.filter, c.ev); got != c.want {
			t.Errorf("%s: got %v", c.filter, got)
		}
	}
	if eventRecord(notable, false, false).Level != LevelNotice || eventRecord(tarpit, false, false).Level != slog.LevelWarn ||
		eventRecord(clean, false, false).Level != slog.LevelInfo {
		t.Error("event levels")
	}
	if r := eventRecord(blockedEvent("/"), false, false); hasField(r, "headers") {
		t.Error("headers included without include_headers")
	}
	if r := eventRecord(blockedEvent("/"), true, false); !hasField(r, "headers") {
		t.Error("headers missing with include_headers")
	}
	// A login attempt ships its endpoint and whether it failed, not the
	// account (that is in the whole decision only); none without one.
	if r := eventRecord(blockedEvent("/"), false, false); hasField(r, "login") || hasField(r, "login_failed") {
		t.Error("login fields without an attempt")
	}
	lg := blockedEvent("/login")
	lg.Request.Login = engine.LoginInfo{Attempt: true, Endpoint: "shop.example.com/login", Account: "ann@example.com", Failed: true}
	if r := eventRecord(lg, false, false); fieldValue(r, "login") != "shop.example.com/login" || fieldValue(r, "login_failed") != true || hasField(r, "login_account") {
		t.Errorf("login fields %+v", r.Fields)
	}
	// include_event: the whole decision, as GELF's full_message, so it
	// can be read back (events.history) with its trace.
	ev := blockedEvent("/x")
	r := eventRecord(ev, false, true)
	var back events.Event
	if err := json.Unmarshal([]byte(r.Full), &back); err != nil || back.Request.ID != ev.Request.ID || back.Decision.Action != ev.Decision.Action {
		t.Fatalf("full event: %v %+v", err, back.Request)
	}
	var gelf map[string]any
	if err := json.Unmarshal(newGELFEncoder(&Output{Hostname: "w1"}).encode(r), &gelf); err != nil || gelf["full_message"] != r.Full {
		t.Fatalf("gelf full_message: %v %v", err, gelf["full_message"])
	}
	if eventRecord(ev, false, false).Full != "" {
		t.Error("the whole event shipped without include_event")
	}
	// In a JSON line (json and loki outputs) too, as the field
	// full_message; never in a record shortened for a datagram.
	var line map[string]any
	if err := json.Unmarshal(r.appendJSON(nil), &line); err != nil || line["full_message"] != r.Full {
		t.Fatalf("json full_message: %v %v", err, line["full_message"])
	}
	if r.shrunk(256).Full != "" {
		t.Error("a shortened record keeps the whole event")
	}
	for typ, ok := range map[string]bool{"loki": true, "json": true, "gelf": true, "syslog": false} {
		err := Prepare([]Output{{Type: typ, URL: "tcp://collector:5140", IncludeEvent: true}})
		if typ == "loki" {
			err = Prepare([]Output{{Type: typ, URL: "http://loki:3100", IncludeEvent: true}})
		}
		if (err == nil) != ok {
			t.Errorf("include_event on %s: %v", typ, err)
		}
	}
}

func fieldValue(r *Record, k string) any {
	for _, f := range r.Fields {
		if f.Key == k {
			return f.Value
		}
	}
	return nil
}

func hasField(r *Record, k string) bool {
	for _, f := range r.Fields {
		if f.Key == k {
			return true
		}
	}
	return false
}

func TestHandlerGroupsAttrsAndStreams(t *testing.T) {
	var console bytes.Buffer
	s := &Shipper{minLevel: slog.LevelWarn}
	o := &output{streams: map[string]bool{StreamApp: true, StreamAudit: true}, minLevel: slog.LevelWarn,
		queue: make(chan *Record, 10)}
	s.outputs = []*output{o}
	log := slog.New(s.Handler(slog.NewTextHandler(&console, nil)))

	log.Info("below the output level") // console only
	log.With("component", "edge").WithGroup("req").Warn("slow", "ms", 12, slog.Group("tls", "v", "1.3"))
	log.With(StreamKey, StreamAudit).Info("ban added", "id", "b1") // audit ignores the app level
	if len(o.queue) != 2 {
		t.Fatalf("queued %d", len(o.queue))
	}
	r := <-o.queue
	want := []Field{{"component", "edge"}, {"req.ms", int64(12)}, {"req.tls.v", "1.3"}}
	if r.Stream != StreamApp || len(r.Fields) != 3 || r.Fields[0] != want[0] || r.Fields[1] != want[1] || r.Fields[2] != want[2] {
		t.Errorf("record %+v", r)
	}
	if r = <-o.queue; r.Stream != StreamAudit || r.Message != "ban added" || hasField(r, StreamKey) {
		t.Errorf("audit record %+v", r)
	}
	if strings.Count(console.String(), "\n") != 3 {
		t.Errorf("console should see everything:\n%s", console.String())
	}
}

// A slow or dead destination must never block logging or requests.
func TestQueueFullDrops(t *testing.T) {
	s := newShipper(t, Output{Type: "json", URL: "tcp://127.0.0.1:1", Queue: 2, Streams: []string{StreamApp}})
	log := slog.New(s.Handler(slog.NewTextHandler(io.Discard, nil)))
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			log.Info("x")
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("logging blocked on a dead output")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	s.Close(ctx)
	if s.outputs[0].dropped.Load() == 0 {
		t.Error("nothing counted as dropped")
	}
	log.Info("after close") // must not panic
}

func TestPrepareValidates(t *testing.T) {
	bad := []Output{
		{Type: "splunk", URL: "tcp://h:1"},
		{Type: "loki", URL: "udp://h:1"},
		{Type: "syslog", URL: "tcp://h"},
		{Type: "syslog", URL: "unix://"},
		{Type: "syslog", URL: "udp://h:514", Facility: "local9"},
		{Type: "json", URL: "tcp://u:p@h:1"},
		{Type: "json", URL: "tcp://h:1", Streams: []string{"debug"}},
		{Type: "json", URL: "tcp://h:1", Events: "some"},
		{Type: "json", URL: "http://h", Headers: map[string]string{"X": "a\r\nInjected: 1"}},
		{Type: "loki", URL: "http://h", Labels: map[string]string{"bad-label": "x"}},
		{Type: "json", URL: "tcp://h:1", Name: "with space"},
	}
	for _, o := range bad {
		if err := Prepare([]Output{o}); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
	ok := []Output{{Type: "syslog", URL: "udp://h:514"}, {Type: "syslog", URL: "unix:///dev/log"}, {Type: "loki", URL: "https://h"}}
	if err := Prepare(ok); err != nil {
		t.Fatal(err)
	}
	if ok[0].Name != "syslog" || ok[1].Name != "syslog-2" || ok[0].Framing != "octet-counting" || len(ok[0].Streams) != 3 {
		t.Errorf("defaults: %+v", ok[:2])
	}
	if err := Prepare([]Output{{Type: "json", URL: "tcp://h:1", Name: "a"}, {Type: "json", URL: "tcp://h:2", Name: "a"}}); err == nil {
		t.Error("duplicate names accepted")
	}
}

func TestUDPSyslogShortensLargeMessages(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := newShipper(t, Output{Type: "syslog", URL: "udp://" + pc.LocalAddr().String(), MaxSize: 2048, IncludeHeaders: true})
	defer closeShipper(s)
	s.Event(blockedEvent("/" + strings.Repeat("x", 5000)))
	buf := make([]byte, 65536)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	msg := string(buf[:n])
	if n > 2048 {
		t.Fatalf("%d bytes", n)
	}
	body := msg[strings.Index(msg, "{"):]
	if !json.Valid([]byte(body)) || !strings.Contains(body, `"client_ip":"198.51.100.7"`) {
		t.Errorf("shortened message should stay valid JSON with the key fields: %s", msg)
	}
}

func TestMetrics(t *testing.T) {
	s := newShipper(t, Output{Type: "json", URL: "udp://127.0.0.1:9", Name: "vector"})
	closeShipper(s)
	var b strings.Builder
	s.WriteMetrics(&b)
	for _, want := range []string{`tempeh_log_records_total{output="vector",type="json",result="sent"} 0`,
		`tempeh_log_output_up{output="vector",type="json"} 0`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %s in\n%s", want, b.String())
		}
	}
	var nilShipper *Shipper
	nilShipper.WriteMetrics(&b)
	nilShipper.Event(blockedEvent("/"))
	nilShipper.Close(context.Background())
}

// Regression: an output that only wants audit records must get them even
// when the console only shows warnings (slog checks the level before the
// handler can see which stream a record belongs to).
func TestAuditShippedWithQuietConsole(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	outs := []Output{{Type: "json", URL: "udp://" + pc.LocalAddr().String(), Streams: []string{StreamAudit}}}
	if err := Prepare(outs); err != nil {
		t.Fatal(err)
	}
	console := slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelWarn})
	s, err := New(outs, console)
	if err != nil {
		t.Fatal(err)
	}
	defer closeShipper(s)
	log := slog.New(s.Handler(console))
	log.Info("rules loaded") // app: not wanted
	log.Info("ban added", StreamKey, StreamAudit, "id", "b1")
	buf := make([]byte, 4096)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal("audit record not shipped:", err)
	}
	if !strings.Contains(string(buf[:n]), `"msg":"ban added"`) {
		t.Errorf("got %s", buf[:n])
	}
}

// An allow rule decided: rules sends the rules that counted, and the
// allow rule and what it overruled go in fields of their own.
func TestTrustedRecord(t *testing.T) {
	ev := blockedEvent("/team/app.git/info/refs")
	ev.Decision.Action, ev.Decision.Trusted = engine.ActionAllow, "mine"
	ev.Decision.Matches = []engine.Match{{Rule: "mine", Mode: engine.ModeEnforce, Action: engine.ActionAllow},
		{Rule: "keyword", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 30, Overruled: true}}
	ev.ResponseMatches = []engine.Match{{Rule: "late", Mode: engine.ModeEnforce, Action: engine.ActionScore, Overruled: true}}
	got := string(eventRecord(ev, false, false).appendJSON(nil))
	for _, want := range []string{`"rules":["mine"]`, `"trusted":"mine"`, `"overruled":["keyword","late"]`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
}
