package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake is a server that answers each command with what reply returns
// (raw RESP).
type fake struct {
	ln    net.Listener
	mu    sync.Mutex
	seen  [][]string
	reply func(args []string) string
}

func newFake(t *testing.T, reply func(args []string) string) *fake {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{ln: ln, reply: reply}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fake) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		args, err := readCommand(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.seen = append(f.seen, args)
		f.mu.Unlock()
		if _, err := io.WriteString(c, f.reply(args)); err != nil {
			return
		}
	}
}

func readCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
	args := make([]string, n)
	for i := range args {
		if _, err := r.ReadString('\n'); err != nil {
			return nil, err
		}
		arg, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		args[i] = strings.TrimSuffix(arg, "\r\n")
	}
	return args, nil
}

func (f *fake) commands() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.seen...)
}

func TestClient(t *testing.T) {
	f := newFake(t, func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "AUTH", "SELECT":
			return "+OK\r\n"
		case "GET":
			if args[1] == "missing" {
				return "$-1\r\n"
			}
			return "$5\r\nva\r\nl\r\n"
		case "INCR":
			return ":42\r\n"
		case "HGETALL":
			return "*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$0\r\n\r\n"
		case "XRANGE":
			return "*1\r\n*2\r\n$3\r\n1-0\r\n*2\r\n$1\r\nn\r\n$1\r\nx\r\n"
		}
		return "-ERR unknown command\r\n"
	})
	c, err := New(Options{URL: "redis://tempeh:s%3Acret@" + f.ln.Addr().String() + "/2"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	v, err := c.Do(ctx, "GET", "k")
	if err != nil || v.String() != "va\r\nl" {
		t.Errorf("GET: %q %v", v.String(), err)
	}
	if v, err := c.Do(ctx, "GET", "missing"); err != nil || !v.IsNil() {
		t.Errorf("GET missing: %+v %v", v, err)
	}
	var reply Error
	if _, err := c.Do(ctx, "NOPE"); !errors.As(err, &reply) || !strings.HasPrefix(string(reply), "ERR") {
		t.Errorf("error reply: %v", err)
	}
	vs, err := c.Pipeline(ctx, [][]any{{"INCR", "n"}, {"HGETALL", "h"}, {"NOPE"}, {"XRANGE", "s", "-", "+"}})
	if err != nil || len(vs) != 4 {
		t.Fatalf("pipeline: %v %v", vs, err)
	}
	if n, _ := vs[0].Int(); n != 42 {
		t.Errorf("INCR: %d", n)
	}
	if m := vs[1].Map(); m["a"] != "1" || m["b"] != "" || len(m) != 2 {
		t.Errorf("HGETALL: %v", m)
	}
	if vs[2].Err() == nil {
		t.Error("the error reply in the pipeline got lost")
	}
	if e := vs[3].Array(); len(e) != 1 || e[0].Array()[0].String() != "1-0" {
		t.Errorf("XRANGE: %+v", vs[3])
	}

	// The connection logged in once and is reused.
	cmds := f.commands()
	if fmt.Sprint(cmds[0]) != "[AUTH tempeh s:cret]" || fmt.Sprint(cmds[1]) != "[SELECT 2]" {
		t.Errorf("setup: %v", cmds[:2])
	}
	auths := 0
	for _, c := range cmds {
		if c[0] == "AUTH" {
			auths++
		}
	}
	if auths != 1 {
		t.Errorf("%d logins, want 1 (pooled)", auths)
	}
}

func TestPasswordOnly(t *testing.T) {
	f := newFake(t, func(args []string) string { return "+OK\r\n" })
	c, err := New(Options{URL: "redis://secret@" + f.ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Do(context.Background(), "PING"); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(f.commands()[0]); got != "[AUTH secret]" {
		t.Errorf("login: %s", got)
	}
}

func TestBadReplies(t *testing.T) {
	for _, bad := range []string{
		"$99999999999\r\n",           // larger than allowed
		"*9999999\r\n",               // too many elements
		"?what\r\n",                  // unknown type
		"$3\r\nabcde",                // not terminated
		strings.Repeat("*1\r\n", 20), // nested too deep
	} {
		f := newFake(t, func([]string) string { return bad })
		c, _ := New(Options{URL: "redis://" + f.ln.Addr().String(), Timeout: time.Second})
		if _, err := c.Do(context.Background(), "PING"); err == nil {
			t.Errorf("%q accepted", bad)
		}
		c.Close()
	}
}

func TestURLs(t *testing.T) {
	for _, u := range []string{"http://x", "redis://", "redis://h/x", "redis://h/-1"} {
		if _, err := New(Options{URL: u}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	c, err := New(Options{URL: "rediss://cache.example.com"})
	if err != nil || c.Addr() != "cache.example.com:6379" || c.tls == nil {
		t.Errorf("rediss: %+v %v", c, err)
	}
}

func TestDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	c, _ := New(Options{URL: "redis://" + addr, Timeout: 500 * time.Millisecond})
	if _, err := c.Do(context.Background(), "PING"); err == nil {
		t.Error("no error without a server")
	}
}

// Regression: lengths a reply announces cost nothing until the data comes,
// and a reply larger than maxReply is refused.
func TestReplyBudget(t *testing.T) {
	announced := strings.Repeat("*1000000\r\n", 9) // then the connection ends
	f := newFake(t, func([]string) string { return announced })
	c, _ := New(Options{URL: "redis://" + f.ln.Addr().String(), Timeout: time.Second})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := c.Do(context.Background(), "PING"); err == nil {
		t.Error("an unfinished reply was accepted")
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 16<<20 {
		t.Errorf("announced lengths allocated %d MB", d>>20)
	}
	c.Close()

	nils := "*5\r\n" + strings.Repeat("*1000000\r\n"+strings.Repeat("$-1\r\n", 1000000), 5)
	f = newFake(t, func([]string) string { return nils })
	c, _ = New(Options{URL: "redis://" + f.ln.Addr().String(), Timeout: 10 * time.Second})
	defer c.Close()
	if _, err := c.Do(context.Background(), "PING"); !errors.Is(err, errTooLarge) {
		t.Errorf("5 million values: %v", err)
	}
}
