package logship

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// encodeFunc turns a record into one message (without framing).
type encodeFunc func(*Record) []byte

// streamSender writes framed messages over TCP, TLS or a unix stream
// socket, reconnecting with backoff. Without a spool delivery is at most
// once: messages buffered when a connection breaks are counted as failed,
// not resent. A spool sends them again, after a pause.
type streamSender struct {
	o      *output
	dial   func(ctx context.Context) (net.Conn, error)
	encode encodeFunc
	frame  func(b *bufio.Writer, msg []byte)
}

func (s *streamSender) run() {
	o := s.o
	defer close(o.done)
	var conn net.Conn
	var bw *bufio.Writer
	pending := 0 // messages in bw not yet flushed
	backoff := time.Second
	fail := func(err error) {
		o.retry(pending, err)
		pending = 0
		if conn != nil {
			conn.Close()
			conn = nil
		}
	}
	defer func() {
		if conn != nil {
			if pending > 0 {
				conn.SetWriteDeadline(time.Now().Add(o.opt.Timeout))
				o.settle(pending, bw.Flush())
			}
			conn.Close()
		}
	}()
	for {
		r, ok := o.next()
		if !ok {
			return
		}
		for conn == nil {
			ctx, cancel := context.WithTimeout(context.Background(), o.opt.Timeout)
			c, err := s.dial(ctx)
			cancel()
			if err == nil {
				conn, backoff = c, time.Second
				bw = bufio.NewWriterSize(conn, 64<<10)
				break
			}
			if r != nil {
				o.retry(1, err) // this record is lost (a spool hands it out again); later ones wait
				r = nil
			}
			if !o.wait(backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
		}
		if r == nil {
			continue
		}
		conn.SetWriteDeadline(time.Now().Add(o.opt.Timeout))
		s.frame(bw, s.encode(r))
		pending++
		// Flush when the queue is drained, so records go out promptly at
		// low rates and in large writes under load.
		if o.idle() || bw.Buffered() > 32<<10 {
			if err := bw.Flush(); err != nil {
				fail(err)
				// A spool sends them again: not at once, in case the
				// destination takes connections and drops them.
				if o.sp != nil {
					if !o.wait(backoff) {
						return
					}
					backoff = min(backoff*2, 30*time.Second)
				}
				continue
			}
			o.delivered(pending)
			pending = 0
		}
	}
}

// Framings for stream transports.
func octetCounting(b *bufio.Writer, msg []byte) { // RFC 6587 / RFC 5425
	b.WriteString(strconv.Itoa(len(msg)))
	b.WriteByte(' ')
	b.Write(msg)
}

func newlineFraming(b *bufio.Writer, msg []byte) {
	b.Write(msg)
	b.WriteByte('\n')
}

func nulFraming(b *bufio.Writer, msg []byte) { // GELF over TCP
	b.Write(msg)
	b.WriteByte(0)
}

// datagramSender sends one message per packet (UDP, unix datagram sockets).
type datagramSender struct {
	o       *output
	network string
	addr    string
	packets func(*Record) ([][]byte, error)
}

func (s *datagramSender) run() {
	o := s.o
	defer close(o.done)
	var conn net.Conn
	backoff := time.Second
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	for {
		r, ok := o.next()
		if !ok {
			return
		}
		if conn == nil {
			c, err := net.DialTimeout(s.network, s.addr, o.opt.Timeout)
			if err != nil {
				o.retry(1, err)
				if !o.wait(backoff) {
					return
				}
				backoff = min(backoff*2, 30*time.Second)
				continue
			}
			conn, backoff = c, time.Second
		}
		pkts, err := s.packets(r)
		if err != nil {
			o.gaveUp(1, err) // it does not fit in a datagram
			continue
		}
		for _, p := range pkts {
			conn.SetWriteDeadline(time.Now().Add(o.opt.Timeout))
			if _, err = conn.Write(p); err != nil {
				break
			}
		}
		if err == nil {
			o.delivered(1)
			continue
		}
		o.retry(1, err)
		if s.network != "udp" {
			conn.Close() // a unix socket may have been recreated: reconnect
			conn = nil
		}
		if o.sp != nil {
			if !o.wait(backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}
}

// httpSender posts batches of records.
type httpSender struct {
	o       *output
	client  *http.Client
	url     string
	headers http.Header
	body    func([]*Record) []byte
	ctype   string
}

func (s *httpSender) run() {
	o := s.o
	defer close(o.done)
	backoff := time.Second
	for {
		first, ok := o.next()
		if !ok {
			return
		}
		batch := []*Record{first}
		timer := time.NewTimer(o.opt.BatchWait)
		for len(batch) < o.opt.BatchSize {
			r, ok := o.poll(timer.C) // false at shutdown: deliver this batch; next() drains the rest
			if !ok {
				break
			}
			batch = append(batch, r)
		}
		timer.Stop()
		if o.quitting() {
			return
		}
		if !s.send(batch) {
			backoff = time.Second
			continue
		}
		// A spool hands the batch out again: after a pause.
		if o.sp != nil {
			if !o.wait(backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}
}

// send delivers a batch, trying three times; it reports a failure that
// may pass.
func (s *httpSender) send(batch []*Record) (temporary bool) {
	o := s.o
	body := s.body(batch)
	var err error
	for attempt, delay := 0, time.Second; attempt < 3; attempt, delay = attempt+1, delay*2 {
		if attempt > 0 && !o.wait(delay) {
			break
		}
		if temporary, err = s.post(body); err == nil || !temporary {
			break
		}
	}
	switch {
	case err == nil:
		o.delivered(len(batch))
	case temporary:
		o.retry(len(batch), err)
	default:
		o.gaveUp(len(batch), err) // refused: sending it again would not help
	}
	return err != nil && temporary
}

// post sends one request; retry reports whether a failure may be temporary.
func (s *httpSender) post(body []byte) (retry bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.o.opt.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header = s.headers.Clone()
	req.Header.Set("Content-Type", s.ctype)
	resp, err := s.client.Do(req)
	if err != nil {
		return true, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return false, nil
	}
	return resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests,
		fmt.Errorf("HTTP %d", resp.StatusCode)
}

// newHTTPClient never follows redirects: a redirect could carry the
// configured credentials to another host.
func newHTTPClient(cfg *tls.Config, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = cfg
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ndjson joins records as JSON lines.
func ndjson(recs []*Record) []byte {
	var b []byte
	for _, r := range recs {
		b = r.appendJSON(b)
		b = append(b, '\n')
	}
	return b
}

func resolveHeaders(h map[string]string) (http.Header, error) {
	out := http.Header{}
	for k, v := range h {
		s, err := resolveSecret(v)
		if err != nil {
			return nil, fmt.Errorf("header %s: %w", k, err)
		}
		if strings.ContainsAny(s, "\r\n") {
			return nil, errors.New("header " + k + " contains a line break")
		}
		out.Set(k, s)
	}
	return out, nil
}
