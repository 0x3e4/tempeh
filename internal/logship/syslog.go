package logship

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

var facilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
	"uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// syslogEncoder renders RFC 5424 or RFC 3164 messages. The message part is
// the record as JSON (optionally behind rsyslog's "@cee:" cookie), so
// collectors can parse it without guessing.
type syslogEncoder struct {
	rfc3164  bool
	facility int
	host     string
	app      string
	pid      string
	cee      bool
}

func newSyslogEncoder(o *Output) (*syslogEncoder, error) {
	e := &syslogEncoder{rfc3164: o.Format == "rfc3164", host: o.Hostname, app: o.AppName,
		pid: strconv.Itoa(os.Getpid()), cee: o.CEE}
	f, ok := facilities[o.Facility]
	if !ok {
		return nil, fmt.Errorf("unknown syslog facility %q", o.Facility)
	}
	e.facility = f
	if e.host == "" {
		e.host, _ = os.Hostname()
	}
	e.host = headerToken(e.host, 255)
	e.app = headerToken(e.app, 48)
	return e, nil
}

// headerToken makes a value safe for a syslog header field: printable
// ASCII without spaces, bounded, "-" when empty (RFC 5424 NILVALUE).
func headerToken(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	if s == "" {
		return "-"
	}
	return s
}

func (e *syslogEncoder) encode(r *Record) []byte {
	pri := e.facility*8 + severity(r.Level)
	var b []byte
	if e.rfc3164 {
		// <PRI>Mmm dd hh:mm:ss HOST TAG[PID]: MSG
		b = fmt.Appendf(b, "<%d>%s %s %s[%s]: ", pri, r.Time.Format(time.Stamp), e.host, e.app, e.pid)
	} else {
		// <PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG; MSGID is the stream.
		b = fmt.Appendf(b, "<%d>1 %s %s %s %s %s - ", pri, r.Time.UTC().Format("2006-01-02T15:04:05.000000Z07:00"),
			e.host, e.app, e.pid, r.Stream)
	}
	if e.cee {
		b = append(b, "@cee: "...)
	}
	return r.appendJSON(b)
}
