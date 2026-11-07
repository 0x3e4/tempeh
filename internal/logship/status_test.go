package logship

import (
	"bufio"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The log test reaches a working output and says so; one that cannot be
// reached is reported failing, with why.
func TestShipperTestAndStatus(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		frame, _ := bufio.NewReader(c).ReadString(0) // GELF over TCP: one message per null byte
		got <- frame
	}()
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()

	s := newShipper(t,
		Output{Name: "graylog", Type: "gelf", URL: "tcp://" + ln.Addr().String(), Streams: []string{"audit"}},
		Output{Name: "gone", Type: "gelf", URL: "tcp://" + deadAddr, Streams: []string{"events"}, Events: "all"})
	defer closeShipper(s)

	before := s.Status()
	if len(before) != 2 || before[0].State != "waiting" || before[1].Events != "all" || before[0].Events != "" {
		t.Fatalf("before: %+v", before)
	}
	out := s.Test("a", 3*time.Second)
	if out[0].State != "up" || out[0].Sent != 1 || out[0].LastError != "" {
		t.Errorf("working output: %+v", out[0])
	}
	select {
	case f := <-got:
		if !strings.Contains(f, TestMessage) || !strings.Contains(f, `"_node":"a"`) {
			t.Errorf("record: %q", f)
		}
	case <-time.After(3 * time.Second):
		t.Error("the test record did not arrive")
	}
	if out[1].State != "down" || out[1].Failed == 0 || !strings.Contains(out[1].LastError, "refused") || out[1].LastErrorAt.IsZero() {
		t.Errorf("unreachable output: %+v", out[1])
	}

	var none *Shipper
	if none.Status() != nil || none.Test("a", time.Second) != nil {
		t.Error("a nil shipper reports outputs")
	}
}

// An API key in an output's URL is not shown: not in the URL, not in the
// error net/http writes the whole URL into.
func TestStatusHidesTheQuery(t *testing.T) {
	u, _ := url.Parse("https://user:pw@logs.example.net/loki/api/v1/push?api_key=s3cr3t")
	o := &output{opt: Output{Name: "loki", Type: "loki"}, url: u}
	o.lastErr.set(errors.New(`Post "https://user:pw@logs.example.net/loki/api/v1/push?api_key=s3cr3t": dial tcp: connection refused`))
	st := o.status()
	if st.URL != "https://logs.example.net/loki/api/v1/push" {
		t.Errorf("URL %q", st.URL)
	}
	if strings.Contains(st.LastError, "s3cr3t") || strings.Contains(st.LastError, "pw") || !strings.Contains(st.LastError, "connection refused") {
		t.Errorf("error %q", st.LastError)
	}
}

// Regression: net/http writes the URL with the password as *** and the
// query kept, which no string match of the configured URL finds. Neither
// the status (read by viewers) nor the log may show the query's key.
func TestStatusHidesTheQueryOfARealError(t *testing.T) {
	var logged strings.Builder
	u, _ := url.Parse("https://user:pw@logs.example.net/ingest?api_key=s3cr3t")
	o := &output{opt: Output{Name: "vendor", Type: "json"}, url: u, log: slog.New(slog.NewTextHandler(&logged, nil))}
	o.failing(&url.Error{Op: "Post", URL: "https://user:***@logs.example.net/ingest?api_key=s3cr3t", Err: errors.New("dial tcp: connection refused")})
	st := o.status()
	if strings.Contains(st.LastError, "s3cr3t") || strings.Contains(st.LastError, "***") || !strings.Contains(st.LastError, "connection refused") {
		t.Errorf("status error %q", st.LastError)
	}
	if strings.Contains(logged.String(), "s3cr3t") {
		t.Errorf("logged: %s", logged.String())
	}
}
