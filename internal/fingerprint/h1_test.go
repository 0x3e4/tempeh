package fingerprint

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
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

// headLines is how the head was split before H1Capture split it as it
// arrives: all of it at once. The capture must read the same.
func headLines(buf []byte) ([]string, bool) {
	var lines []string
	for len(buf) > 0 {
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return nil, false
		}
		line := string(bytes.TrimSuffix(buf[:i], []byte("\r")))
		buf = buf[i+1:]
		switch {
		case line == "" && len(lines) == 0:
			continue
		case line == "":
			return lines, true
		}
		lines = append(lines, line)
	}
	return nil, false
}

// Regression: a head that arrives a byte at a time costs about what it
// costs whole. Splitting the whole buffer again on every read made it
// quadratic: 1.6 s for a 16 KiB head, before any decision.
func TestH1CaptureLinear(t *testing.T) {
	head := []byte("GET / HTTP/1.1\r\n")
	for len(head) < maxH1Head-40 {
		head = append(head, "x-padding-header-aaaaaaaaaa:b\r\n"...)
	}
	start := time.Now()
	var whole H1Capture
	whole.Feed(head)
	once := time.Since(start)
	start = time.Now()
	var slow H1Capture
	for i := range head {
		slow.Feed(head[i : i+1])
	}
	bytewise := time.Since(start)
	if bytewise > 50*once && bytewise > 50*time.Millisecond {
		t.Errorf("a %d-byte head: %v whole, %v a byte at a time", len(head), once, bytewise)
	}
	// Byte by byte reads the same as whole, and as the head split at once.
	full := append(append([]byte{}, head...), "\r\n"...)
	var a, b H1Capture
	a.Feed(full)
	for i := range full {
		b.Feed(full[i : i+1])
	}
	lines, _ := headLines(full)
	want := parseH1(lines)
	if a.H1 == nil || b.H1 == nil || want == nil || !slices.Equal(a.H1.Names, want.Names) || !slices.Equal(b.H1.Names, want.Names) {
		t.Errorf("whole %v, byte by byte %v, at once %v", a.H1, b.H1, want)
	}
}
