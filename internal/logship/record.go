// Package logship sends tempeh's logs to external logging systems: syslog
// (RFC 5424 and RFC 3164 over UDP, TCP, TLS or a local socket), GELF
// (Graylog: UDP with chunking, TCP, HTTP), JSON lines (UDP, TCP, HTTP; for
// Vector, Fluent Bit, Logstash, ...) and Grafana Loki.
//
// Three streams can be shipped, each selectable per output:
//
//	events  one record per request decision (filtered: notable, blocked or all)
//	audit   changes to what is enforced: admin API calls, kernel escalations
//	app     tempeh's own log: startup, reloads, warnings, errors
//
// Shipping never slows down request handling: every output has a bounded
// queue and its own goroutine, and records are dropped (and counted) when an
// output cannot keep up.
package logship

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Streams.
const (
	StreamEvents = "events"
	StreamAudit  = "audit"
	StreamApp    = "app"
)

// StreamKey is the log attribute that routes a record to a stream other
// than "app": log.Info("ban added", logship.StreamKey, logship.StreamAudit).
const StreamKey = "stream"

// LevelNotice sits between Info and Warn, like syslog's notice severity.
const LevelNotice = slog.Level(2)

// Field is one key/value pair of a record. Values are strings, numbers,
// booleans, string slices or maps; anything else is rendered as a string.
type Field struct {
	Key   string
	Value any
}

// Record is one log entry, shared read-only by every output.
type Record struct {
	Time    time.Time
	Stream  string
	Level   slog.Level
	Message string
	Fields  []Field
	// Full is the whole decision as JSON (include_event), for GELF's
	// full_message (a text field, which Graylog indexes however long it is)
	// and the field of that name in a JSON line.
	Full string
}

// levelName is the lowercase level name used in JSON and as a Loki label.
func levelName(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "error"
	case l >= slog.LevelWarn:
		return "warning"
	case l >= LevelNotice:
		return "notice"
	case l >= slog.LevelInfo:
		return "info"
	default:
		return "debug"
	}
}

// severity maps a level to a syslog severity (also used by GELF).
func severity(l slog.Level) int {
	switch {
	case l >= slog.LevelError:
		return 3
	case l >= slog.LevelWarn:
		return 4
	case l >= LevelNotice:
		return 5
	case l >= slog.LevelInfo:
		return 6
	default:
		return 7
	}
}

// ParseLevel accepts debug, info, notice, warn/warning and error.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "notice":
		return LevelNotice, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("unknown level %q (debug, info, notice, warn, error)", s)
}

// appendJSON renders the record as one JSON object: time, stream, level,
// msg, then the fields in order. JSON escaping keeps client-controlled
// values from breaking the framing of any transport: the output never
// contains a raw newline, NUL or other control character.
func (r *Record) appendJSON(b []byte, extra ...Field) []byte {
	b = append(b, `{"time":`...)
	b = appendValue(b, r.Time.UTC().Format(time.RFC3339Nano))
	b = append(b, `,"stream":`...)
	b = appendValue(b, r.Stream)
	b = append(b, `,"level":`...)
	b = appendValue(b, levelName(r.Level))
	b = append(b, `,"msg":`...)
	b = appendValue(b, r.Message)
	for _, fs := range [][]Field{extra, r.Fields} {
		for _, f := range fs {
			b = append(b, ',')
			b = appendValue(b, f.Key)
			b = append(b, ':')
			b = appendValue(b, f.Value)
		}
	}
	if r.Full != "" { // include_event's, kept through the spool
		b = append(b, `,"full_message":`...)
		b = appendValue(b, r.Full)
	}
	return append(b, '}')
}

func appendValue(b []byte, v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return appendValue(b, fmt.Sprint(v))
	}
	return append(b, bytes.TrimSuffix(buf.Bytes(), []byte("\n"))...)
}

// shrunk returns a copy with long string fields cut and maps dropped, for
// transports with a size limit (syslog over UDP), without the whole
// decision.
func (r *Record) shrunk(limit int) *Record {
	c := *r
	c.Full = ""
	c.Message = cut(c.Message, limit)
	c.Fields = make([]Field, 0, len(r.Fields))
	for _, f := range r.Fields {
		switch v := f.Value.(type) {
		case string:
			f.Value = cut(v, limit)
		case map[string]string:
			continue
		}
		c.Fields = append(c.Fields, f)
	}
	return &c
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
