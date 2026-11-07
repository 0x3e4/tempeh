package edge

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The header order of an HTTP/1.1 connection, as the client sent it, on
// the HTTP listener; a browser User-Agent whose Host is not first is noted.
func TestHTTP1HeaderOrder(t *testing.T) {
	h := newHarness(t, "")
	ts := httptest.NewUnstartedServer(h.srv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts.Listener = captureListener{Listener: ln, plain: true}
	ts.Config.ConnContext = connContext
	ts.Start()
	defer ts.Close()

	send := func(head string) {
		t.Helper()
		c, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// Two requests on the connection: both carry the first one's order.
		if _, err := c.Write([]byte(head + head)); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		for range 2 {
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		}
	}

	send("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: " + browserUA + "\r\nAccept: text/html\r\nAccept-Language: en\r\n\r\n")
	ev := h.srv.Events.Recent(1, nil)[0]
	want := []string{"Host", "User-Agent", "Accept", "Accept-Language"}
	if h1 := ev.Request.HTTP1; !h1.Present || !slices.Equal(h1.HeaderOrder, want) || len(h1.Fingerprint) != 12 || findMatch(ev, "browser-host-not-first") != nil {
		t.Fatalf("browser: %+v %s", h1, rules(ev))
	}

	send("GET / HTTP/1.1\r\nuser-agent: " + browserUA + "\r\naccept-language: en\r\naccept: text/html\r\nhost: 127.0.0.1\r\n\r\n")
	ev = h.srv.Events.Recent(1, nil)[0]
	if h1 := ev.Request.HTTP1; h1.HeaderOrder[0] != "user-agent" || findMatch(ev, "browser-host-not-first") == nil {
		t.Fatalf("host last: %+v %s", h1, rules(ev))
	}
	if !strings.Contains(rules(ev), "browser-host-not-first") {
		t.Error("rule not in the decision")
	}
}

// Through a trusted proxy the order is the proxy's: it is not recorded.
func TestHTTP1HeaderOrderBehindProxy(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1/32]\n")
	ts := httptest.NewUnstartedServer(h.srv)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ts.Listener = captureListener{Listener: ln, plain: true}
	ts.Config.ConnContext = connContext
	ts.Start()
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("User-Agent", browserUA)
	_, ev := h.do(ts.Client(), req)
	if ev.Request.HTTP1.Present {
		t.Errorf("recorded behind a trusted proxy: %+v", ev.Request.HTTP1)
	}
}
