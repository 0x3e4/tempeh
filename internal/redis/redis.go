// Package redis is a small client for Redis and Valkey: one server, RESP2,
// TLS, ACL users, pipelining. It is what tempeh needs to share state
// between workers and no more: no Sentinel, no Cluster, no Pub/Sub.
package redis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/tlslink"
)

// Options configure a Client.
type Options struct {
	// URL is redis://[user:password@]host[:port][/db] or rediss:// for
	// TLS.
	URL string
	// CAFile verifies the server's certificate for rediss:// (default: the
	// system's roots).
	CAFile string
	// Timeout bounds dialing and each round trip without a deadline of its
	// own (default 2s).
	Timeout time.Duration
	// Pool is how many idle connections are kept (default 8).
	Pool int
}

// Client is safe for concurrent use.
type Client struct {
	addr      string
	user      string
	password  string
	db        int
	tls       *tls.Config
	timeout   time.Duration
	idle      chan *conn
	closeOnce sync.Once
	closed    chan struct{}
}

// Error is an error reply from the server.
type Error string

func (e Error) Error() string { return string(e) }

// ErrNil is returned by the typed helpers for a nil reply.
var ErrNil = errors.New("redis: nil")

// New checks the options; connections are made when needed.
func New(opt Options) (*Client, error) {
	u, err := url.Parse(opt.URL)
	if err != nil {
		return nil, fmt.Errorf("redis url: %w", err)
	}
	c := &Client{timeout: opt.Timeout, closed: make(chan struct{})}
	if c.timeout <= 0 {
		c.timeout = 2 * time.Second
	}
	switch u.Scheme {
	case "redis":
	case "rediss":
		c.tls = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		if opt.CAFile != "" {
			pem, err := os.ReadFile(opt.CAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("%s: no certificate", opt.CAFile)
			}
			c.tls.RootCAs = pool
		}
	default:
		return nil, fmt.Errorf("redis url: scheme %q (want redis or rediss)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("redis url: no host")
	}
	port := u.Port()
	if port == "" {
		port = "6379"
	}
	c.addr = net.JoinHostPort(u.Hostname(), port)
	if c.tls != nil {
		c.tls = tlslink.Config(tlslink.Redis, c.addr, c.tls)
	}
	if u.User != nil {
		c.user = u.User.Username()
		c.password, _ = u.User.Password()
		if _, set := u.User.Password(); !set {
			// redis://secret@host: a password without a user.
			c.user, c.password = "", u.User.Username()
		}
	}
	if db := strings.Trim(u.Path, "/"); db != "" {
		if c.db, err = strconv.Atoi(db); err != nil || c.db < 0 {
			return nil, fmt.Errorf("redis url: database %q", db)
		}
	}
	n := opt.Pool
	if n <= 0 {
		n = 8
	}
	c.idle = make(chan *conn, n)
	return c, nil
}

// Addr is the server's address, for logs.
func (c *Client) Addr() string { return c.addr }

// Close closes the idle connections; connections in use close when they
// are done.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		for {
			select {
			case cn := <-c.idle:
				cn.nc.Close()
			default:
				return
			}
		}
	})
}

// Do sends one command and returns its reply. An error reply is returned as
// an Error.
func (c *Client) Do(ctx context.Context, args ...any) (Value, error) {
	vs, err := c.Pipeline(ctx, [][]any{args})
	if err != nil {
		return Value{}, err
	}
	return vs[0], vs[0].Err()
}

// Pipeline sends the commands in one round trip. err is a connection
// failure; an error reply to one command is that Value's Err.
func (c *Client) Pipeline(ctx context.Context, cmds [][]any) ([]Value, error) {
	if len(cmds) == 0 {
		return nil, nil
	}
	cn, err := c.get(ctx)
	if err != nil {
		return nil, err
	}
	out, err := cn.roundTrip(ctx, c.timeout, cmds)
	c.put(cn, err)
	return out, err
}

func (c *Client) get(ctx context.Context) (*conn, error) {
	select {
	case cn := <-c.idle:
		return cn, nil
	case <-c.closed:
		return nil, errors.New("redis: client closed")
	default:
	}
	return c.dial(ctx)
}

// put returns a healthy connection to the pool.
func (c *Client) put(cn *conn, err error) {
	var reply Error
	if err != nil && !errors.As(err, &reply) {
		cn.nc.Close()
		return
	}
	select {
	case <-c.closed:
		cn.nc.Close()
		return
	default:
	}
	select {
	case c.idle <- cn:
	default:
		cn.nc.Close()
	}
}

func (c *Client) dial(ctx context.Context) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var nc net.Conn
	var err error
	if c.tls != nil {
		d := &tls.Dialer{Config: c.tls}
		nc, err = d.DialContext(ctx, "tcp", c.addr)
	} else {
		var d net.Dialer
		nc, err = d.DialContext(ctx, "tcp", c.addr)
	}
	if err != nil {
		return nil, err
	}
	cn := &conn{nc: nc, r: bufio.NewReaderSize(nc, 32<<10), w: bufio.NewWriterSize(nc, 32<<10)}
	var setup [][]any
	switch {
	case c.user != "":
		setup = append(setup, []any{"AUTH", c.user, c.password})
	case c.password != "":
		setup = append(setup, []any{"AUTH", c.password})
	}
	if c.db != 0 {
		setup = append(setup, []any{"SELECT", c.db})
	}
	if len(setup) > 0 {
		vs, err := cn.roundTrip(ctx, c.timeout, setup)
		if err == nil {
			for _, v := range vs {
				if err = v.Err(); err != nil {
					break
				}
			}
		}
		if err != nil {
			nc.Close()
			return nil, fmt.Errorf("redis %s: %w", c.addr, err)
		}
	}
	return cn, nil
}

type conn struct {
	nc net.Conn
	r  *bufio.Reader
	w  *bufio.Writer
}

func (cn *conn) roundTrip(ctx context.Context, timeout time.Duration, cmds [][]any) ([]Value, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	cn.nc.SetDeadline(deadline)
	for _, args := range cmds {
		if err := writeCommand(cn.w, args); err != nil {
			return nil, err
		}
	}
	if err := cn.w.Flush(); err != nil {
		return nil, err
	}
	out := make([]Value, len(cmds))
	for i := range out {
		left := maxReply
		v, err := readValue(cn.r, 0, &left)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// errTooLarge is a reply beyond maxReply.
var errTooLarge = errors.New("redis: reply too large")

func writeCommand(w *bufio.Writer, args []any) error {
	fmt.Fprintf(w, "*%d\r\n", len(args))
	for _, a := range args {
		var b []byte
		switch v := a.(type) {
		case string:
			b = []byte(v)
		case []byte:
			b = v
		case int:
			b = strconv.AppendInt(nil, int64(v), 10)
		case int64:
			b = strconv.AppendInt(nil, v, 10)
		case uint64:
			b = strconv.AppendUint(nil, v, 10)
		case float64:
			b = strconv.AppendFloat(nil, v, 'f', -1, 64)
		default:
			return fmt.Errorf("redis: argument of type %T", a)
		}
		fmt.Fprintf(w, "$%d\r\n", len(b))
		w.Write(b)
		w.WriteString("\r\n")
	}
	return nil
}

// Limits on what a reply may hold, so a confused or hostile server cannot
// make tempeh allocate without bound. Memory is taken as the data arrives,
// not for the lengths a reply announces, and a whole reply may take at
// most maxReply: its bytes, and valueCost for each value.
const (
	maxBulk   = 64 << 20
	maxArray  = 1 << 20
	maxDepth  = 8
	maxReply  = 256 << 20
	valueCost = 64
)

// Value is a reply.
type Value struct {
	kind byte // '+', '-', ':', '$', '*'; 0 for a nil reply
	str  string
	num  int64
	arr  []Value
}

// IsNil reports a nil reply (a missing key, a timed out read).
func (v Value) IsNil() bool { return v.kind == 0 }

// Err is the error reply, or nil.
func (v Value) Err() error {
	if v.kind == '-' {
		return Error(v.str)
	}
	return nil
}

// String is a simple or bulk string reply, or an integer as text. An
// error reply has none: its message is Err's, and taken as a value it
// would be a public string standing in for a key.
func (v Value) String() string {
	switch v.kind {
	case ':':
		return strconv.FormatInt(v.num, 10)
	case '-':
		return ""
	}
	return v.str
}

// Int is an integer reply or a string holding one.
func (v Value) Int() (int64, error) {
	switch v.kind {
	case ':':
		return v.num, nil
	case '+', '$':
		return strconv.ParseInt(v.str, 10, 64)
	case 0:
		return 0, ErrNil
	}
	if err := v.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("redis: %c reply is not an integer", v.kind)
}

// Array is the elements of an array reply.
func (v Value) Array() []Value { return v.arr }

// Map is an array reply of field-value pairs (HGETALL).
func (v Value) Map() map[string]string {
	m := make(map[string]string, len(v.arr)/2)
	for i := 0; i+1 < len(v.arr); i += 2 {
		m[v.arr[i].str] = v.arr[i+1].str
	}
	return m
}

func readValue(r *bufio.Reader, depth int, left *int) (Value, error) {
	if depth > maxDepth {
		return Value{}, errors.New("redis: reply nested too deep")
	}
	line, err := readLine(r)
	if err != nil {
		return Value{}, err
	}
	if *left -= valueCost + len(line); *left < 0 {
		return Value{}, errTooLarge
	}
	if len(line) == 0 {
		return Value{}, errors.New("redis: empty reply line")
	}
	kind, rest := line[0], string(line[1:])
	switch kind {
	case '+', '-':
		return Value{kind: kind, str: rest}, nil
	case ':':
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			return Value{}, fmt.Errorf("redis: bad integer %q", rest)
		}
		return Value{kind: ':', num: n}, nil
	case '$':
		n, err := strconv.Atoi(rest)
		if err != nil || n > maxBulk {
			return Value{}, fmt.Errorf("redis: bad bulk length %q", rest)
		}
		if n < 0 {
			return Value{}, nil
		}
		if *left -= n; *left < 0 {
			return Value{}, errTooLarge
		}
		var buf bytes.Buffer
		if _, err := io.CopyN(&buf, r, int64(n)+2); err != nil {
			return Value{}, err
		}
		b := buf.Bytes()
		if b[n] != '\r' || b[n+1] != '\n' {
			return Value{}, errors.New("redis: bulk string not terminated")
		}
		return Value{kind: '$', str: string(b[:n])}, nil
	case '*':
		n, err := strconv.Atoi(rest)
		if err != nil || n > maxArray {
			return Value{}, fmt.Errorf("redis: bad array length %q", rest)
		}
		if n < 0 {
			return Value{}, nil
		}
		arr := make([]Value, 0, min(n, 64))
		for range n {
			v, err := readValue(r, depth+1, left)
			if err != nil {
				return Value{}, err
			}
			arr = append(arr, v)
		}
		return Value{kind: '*', arr: arr}, nil
	}
	return Value{}, fmt.Errorf("redis: unknown reply type %q", kind)
}

func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, errors.New("redis: reply line too long")
	}
	if err != nil {
		return nil, err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return nil, errors.New("redis: line not terminated by CRLF")
	}
	return line[:len(line)-2], nil
}
