package cluster_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/redis"
)

// errorRedis answers every command with what reply says, from a server
// that speaks just enough RESP.
func errorRedis(t *testing.T, reply func(cmd string) string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
					var cmd string
					for i := range n {
						r.ReadString('\n') // the length
						arg, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if i == 0 {
							cmd = strings.ToUpper(strings.TrimSpace(arg))
						}
					}
					if _, err := io.WriteString(c, reply(cmd)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return "redis://" + ln.Addr().String()
}

// An error reply is not a value: a Redis that is loading its data, wants
// a password or refuses a command must not hand out its error message as
// the challenge key, which anyone can read in its documentation.
func TestErrorReplyIsNoSecret(t *testing.T) {
	for _, reply := range []string{
		"-LOADING Redis is loading the dataset in memory\r\n",
		"-NOAUTH Authentication required.\r\n",
		"-NOPERM this user has no permissions to run the 'set' command\r\n",
	} {
		// The first GET finds no key, so Secret offers its own and reads
		// back what Redis holds: the error.
		var missing atomic.Bool
		missing.Store(true)
		url := errorRedis(t, func(cmd string) string {
			if cmd == "GET" && missing.CompareAndSwap(true, false) {
				return "$-1\r\n"
			}
			return reply
		})
		cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: url, Timeout: time.Second}, Node: "a", Sync: time.Second}, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := cl.Secret("challenge-key", func() (string, error) { return "mine", nil })
		if err != nil || got != "mine" {
			t.Fatalf("%q: secret %q, %v", reply, got, err)
		}
		var changed atomic.Value
		cl.Watch("challenge-key", func(v string) { changed.Store(v) })
		cl.Round(context.Background())
		if v := changed.Load(); v != nil {
			t.Fatalf("%q: the key became %q", reply, v)
		}
	}
}
