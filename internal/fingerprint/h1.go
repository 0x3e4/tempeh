package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// maxH1Head bounds the request head an H1Capture reads; maxH1Names the
// header names it keeps.
const (
	maxH1Head  = 16 << 10
	maxH1Names = 64
)

// H1 is what the first request on an HTTP/1.1 connection says about the
// client's HTTP stack: its header names, in the order and the letter case
// it sent them. net/http keeps neither.
type H1 struct {
	Names []string
}

// Fingerprint is a short hash of the names in order, as sent.
func (h *H1) Fingerprint() string {
	sum := sha256.Sum256([]byte(strings.Join(h.Names, ",")))
	return hex.EncodeToString(sum[:6])
}

// H1Capture reads the head of the first request on an HTTP/1.1 connection
// as it arrives.
type H1Capture struct {
	H1    *H1 // nil until the head is complete, and when it is not HTTP/1
	buf   []byte
	off   int      // where the first line not split off yet starts
	scan  int      // how far buf has been searched for the end of that line
	lines []string // the lines split off so far, empty ones before the request line skipped
	done  bool
}

// Done reports whether the capture has what it can get.
func (c *H1Capture) Done() bool { return c.done }

// Feed appends bytes read from the connection. Each byte is looked at once
// and each line split off once, however small the reads: a head sent a byte
// at a time costs what it costs sent whole, not its square.
func (c *H1Capture) Feed(p []byte) {
	if c.done {
		return
	}
	c.buf = append(c.buf, p...)
	for {
		i := bytes.IndexByte(c.buf[c.scan:], '\n')
		if i < 0 {
			c.scan = len(c.buf)
			break
		}
		end := c.scan + i
		line := string(bytes.TrimSuffix(c.buf[c.off:end], []byte("\r")))
		c.off, c.scan = end+1, end+1
		switch {
		case line == "" && len(c.lines) == 0:
			continue
		case line == "":
			if len(c.buf) <= maxH1Head || headSize(c.lines) <= maxH1Head {
				c.H1 = parseH1(c.lines)
			}
			c.finish()
			return
		}
		c.lines = append(c.lines, line)
	}
	if len(c.buf) > maxH1Head {
		c.finish()
	}
}

// Lines are split off the way net/http reads them: a line ends with "\n",
// a "\r" before it is not part of it. Empty lines before the request line
// are skipped; the empty line after the headers ends the head.

func headSize(lines []string) int {
	n := 0
	for _, l := range lines {
		n += len(l) + 2
	}
	return n
}

func (c *H1Capture) finish() {
	c.done = true
	c.buf, c.lines = nil, nil
}

// parseH1 reads the header names of a request head's lines; nil when the
// request line is not HTTP/1's.
func parseH1(lines []string) *H1 {
	if len(lines) == 0 {
		return nil
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return nil
	}
	h := &H1{Names: []string{}}
	for _, l := range lines[1:] {
		if l == "" || l[0] == ' ' || l[0] == '\t' {
			continue // an obsolete line folding: not a name
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok || name == "" || !token(name) {
			continue // net/http refuses the request; what it was does not matter
		}
		if len(h.Names) >= maxH1Names {
			break
		}
		if len(name) > 64 {
			name = name[:64]
		}
		h.Names = append(h.Names, name)
	}
	return h
}

// token reports whether s is an HTTP token, as a header name must be.
func token(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return true
}
