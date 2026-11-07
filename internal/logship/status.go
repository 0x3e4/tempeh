package logship

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OutputStatus is how a log output is doing: for tempeh ctl status and the
// log test.
type OutputStatus struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	URL     string   `json:"url"` // without credentials and query (an API key may be in either)
	Streams []string `json:"streams"`
	Events  string   `json:"events,omitempty"`
	// State is up (the last delivery worked), down (it failed) or waiting
	// (nothing delivered yet: no record for it so far, or still connecting).
	State   string `json:"state"`
	Sent    uint64 `json:"sent"`
	Failed  uint64 `json:"failed"`
	Dropped uint64 `json:"dropped"` // the queue or the spool was full
	// Spooled are the records the spool holds that were not delivered
	// yet, SpoolBytes what it takes on disk, SpoolMB its limit.
	Spooled    uint64 `json:"spooled,omitempty"`
	SpoolBytes int64  `json:"spool_bytes,omitempty"`
	SpoolMB    int    `json:"spool_mb,omitempty"`
	// LastError is the last delivery error, and when it happened.
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
}

// lastError keeps an output's last delivery error.
type lastError struct {
	mu  sync.Mutex
	err string
	at  time.Time
}

func (l *lastError) set(err error) {
	l.mu.Lock()
	l.err, l.at = err.Error(), time.Now()
	l.mu.Unlock()
}

func (l *lastError) get() (string, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err, l.at
}

// shownURL is the output's URL for status and errors: without credentials,
// query and fragment, where collectors take API keys (?dd-api-key=).
func (o *output) shownURL() string {
	u := *o.url
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	return u.String()
}

// scrubbed is err with the URL net/http names in it shown as shownURL
// does. Matching the configured URL as a string misses net/http's own
// spelling of it (user:***@, query kept), so the URL is taken out of the
// *url.Error itself.
func scrubbed(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	shown := "(url)"
	if u, perr := url.Parse(ue.URL); perr == nil {
		u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
		shown = u.String()
	}
	return fmt.Errorf("%s %q: %w", ue.Op, shown, ue.Err)
}

func (o *output) status() OutputStatus {
	st := OutputStatus{Name: o.opt.Name, Type: o.opt.Type, URL: o.shownURL(), Streams: o.opt.Streams,
		Sent: o.sent.Load(), Failed: o.failed.Load(), Dropped: o.dropped.Load(), State: "waiting"}
	if o.streams[StreamEvents] {
		st.Events = o.opt.Events
	}
	switch {
	case o.up.Load():
		st.State = "up"
	case o.down.Load():
		st.State = "down"
	}
	if o.sp != nil {
		st.Spooled, st.SpoolBytes = o.sp.pending()
		st.SpoolMB = o.opt.SpoolMB
	}
	st.LastError, st.LastErrorAt = o.lastErr.get()
	// net/http names the whole URL in its errors.
	st.LastError = strings.ReplaceAll(st.LastError, o.url.String(), st.URL)
	st.LastError = strings.ReplaceAll(st.LastError, o.url.Redacted(), st.URL)
	return st
}

// Status reports every output. A nil Shipper has none.
func (s *Shipper) Status() []OutputStatus {
	if s == nil {
		return nil
	}
	out := make([]OutputStatus, 0, len(s.outputs))
	for _, o := range s.outputs {
		out = append(out, o.status())
	}
	return out
}

// TestMessage is the message of the record Test sends.
const TestMessage = "tempeh log output test"

// Test sends every output a test record, on the first stream it takes, and
// waits up to wait for each to deliver it or fail. It reports the outputs
// as they are then.
func (s *Shipper) Test(node string, wait time.Duration) []OutputStatus {
	if s == nil {
		return nil
	}
	before := make([][2]uint64, len(s.outputs))
	for i, o := range s.outputs {
		before[i] = [2]uint64{o.sent.Load(), o.failed.Load()}
		stream := StreamApp
		if len(o.opt.Streams) > 0 {
			stream = o.opt.Streams[0]
		}
		fields := []Field{{Key: "test", Value: true}}
		if node != "" {
			fields = append(fields, Field{Key: "node", Value: node})
		}
		o.enqueue(&Record{Time: time.Now(), Stream: stream, Level: slog.LevelWarn, Message: TestMessage, Fields: fields})
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		done := true
		for i, o := range s.outputs {
			if o.sent.Load() == before[i][0] && o.failed.Load() == before[i][1] {
				done = false
			}
		}
		if done {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return s.Status()
}
