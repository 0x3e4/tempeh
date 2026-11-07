package fingerprint

import (
	"slices"
	"strings"
	"testing"
)

func TestH1Capture(t *testing.T) {
	firefox := "GET /a HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n" +
		"Accept-Language: en\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n\r\nGET /b HTTP/1.1\r\n"
	requests := "\r\nPOST /api HTTP/1.1\r\nHost: example.com\r\nuser-agent: python-requests/2.32\r\nAccept-Encoding: gzip\r\n" +
		"Accept: */*\r\nX-Folded: a\r\n b\r\nContent-Length: 2\r\n\r\n{}"
	for name, c := range map[string]struct {
		in   string
		want []string
	}{
		"browser":          {firefox, []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection"}},
		"library, folded":  {requests, []string{"Host", "user-agent", "Accept-Encoding", "Accept", "X-Folded", "Content-Length"}},
		"not http/1":       {"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", nil},
		"not a request":    {"hello world\r\n\r\n", nil},
		"bad name skipped": {"GET / HTTP/1.0\r\nHost: x\r\nBad Name: y\r\n: z\r\nOk: 1\r\n\r\n", []string{"Host", "Ok"}},
	} {
		// Byte by byte, as a slow client sends it.
		var cap H1Capture
		for i := 0; i < len(c.in) && !cap.Done(); i++ {
			cap.Feed([]byte{c.in[i]})
		}
		if !cap.Done() {
			t.Errorf("%s: not done", name)
		}
		var got []string
		if cap.H1 != nil {
			got = cap.H1.Names
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
	var big H1Capture
	big.Feed([]byte("GET / HTTP/1.1\r\nX: " + strings.Repeat("a", maxH1Head)))
	if !big.Done() || big.H1 != nil {
		t.Error("a head larger than the bound is still read")
	}
	a := &H1{Names: []string{"Host", "User-Agent"}}
	b := &H1{Names: []string{"Host", "user-agent"}}
	if a.Fingerprint() == b.Fingerprint() || len(a.Fingerprint()) != 12 {
		t.Errorf("fingerprints %s %s", a.Fingerprint(), b.Fingerprint())
	}
}
