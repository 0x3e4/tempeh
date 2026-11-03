package logship

import (
	"bufio"
	"net"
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
