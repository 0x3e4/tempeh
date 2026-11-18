// Package audit keeps the audit records tempeh writes (who changed what,
// who signed in, what was refused, what tempeh did by itself) where the
// dashboard can read them back: a JSONL file per worker, rotated by size,
// and with cluster.redis a capped stream all workers share. Log shipping
// sends the same records to the log systems; this is the copy tempeh
// reads, so nothing of it is kept in memory.
package audit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/flock"
)

// Options configure the audit file (audit: in tempeh.yaml).
type Options struct {
	// Path is the JSONL file; "" puts audit.jsonl next to events.path, and
	// "-" or no events.path with no path keeps none.
	Path string `yaml:"path"`
	// MaxSizeMB is where the file rotates; it keeps one older generation,
	// so a worker holds at most twice this.
	MaxSizeMB int    `yaml:"max_size_mb"`
	Node      string `yaml:"-"` // cluster.node: audit.<node>.jsonl
}

// File is the worker's own audit file.
func (o Options) File() string {
	if o.Node == "" || o.Path == "" {
		return o.Path
	}
	ext := filepath.Ext(o.Path)
	return strings.TrimSuffix(o.Path, ext) + "." + o.Node + ext
}

// The kinds of record, as the dashboard's tabs pick them.
const (
	KindChange    = "change"    // a change, or the attempt at one
	KindSignIn    = "sign-in"   // signing in to the dashboard and out
	KindRefused   = "refused"   // a request turned away for its token or role
	KindAutomatic = "automatic" // what tempeh did by itself
	KindView      = "view"      // a shared link opened
)

// Who acts.
const (
	ActorUser      = "user"      // someone signed in to the dashboard
	ActorToken     = "token"     // the admin API, with a token
	ActorSystem    = "system"    // tempeh itself
	ActorAnonymous = "anonymous" // nobody known: no token, a link's reader
	ActorMCP       = "mcp"       // an MCP client someone allowed, acting as them
)

// Outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeFailure = "failure"
)

// Entry is one audit record.
type Entry struct {
	Time      time.Time      `json:"time"`
	ID        string         `json:"id"`
	Node      string         `json:"node,omitempty"`
	Level     string         `json:"level"` // info or warning
	Message   string         `json:"msg"`
	Kind      string         `json:"kind"`
	Actor     string         `json:"actor"`
	ActorType string         `json:"actor_type"`
	Outcome   string         `json:"outcome"`
	Action    string         `json:"action,omitempty"` // the route: POST /v1/bans
	Status    int            `json:"status,omitempty"`
	Remote    string         `json:"remote,omitempty"`
	Fields    map[string]any `json:"fields,omitempty"` // the rest of the record
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// maxLine bounds one record on disk: a record past it keeps its head and
// says it was cut. Notes are short; this holds the odd long error.
const maxLine = 64 << 10

// Log appends this worker's records to its file and, with a cluster, to
// the shared stream.
type Log struct {
	opt     Options
	file    string
	mu      sync.Mutex
	f       *os.File
	size    int64
	unlock  func()
	stream  Stream // nil without cluster.redis
	dropped uint64
}

// Stream is where the workers share their records (cluster.redis).
type Stream interface {
	Add([]byte)
}

// claimWait is how long Open waits for a worker that is still stopping to
// let its file go.
var claimWait = 30 * time.Second

// ErrInUse means another process writes this worker's audit file.
var ErrInUse = errors.New("another tempeh writes this audit file: give each worker its own cluster.node")

// Open opens the worker's audit file; nil for none.
func Open(o Options) (*Log, error) {
	file := o.File()
	if file == "" || o.Path == "-" {
		return nil, nil
	}
	if o.MaxSizeMB <= 0 {
		o.MaxSizeMB = 50
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		return nil, err
	}
	unlock, err := flock.TryLock(lockPath(file), claimWait)
	if err != nil {
		if errors.Is(err, flock.ErrLocked) {
			return nil, fmt.Errorf("audit.path %s: %w", file, ErrInUse)
		}
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		unlock()
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		unlock()
		return nil, err
	}
	return &Log{opt: o, file: file, f: f, size: st.Size(), unlock: unlock}, nil
}

func lockPath(file string) string {
	return filepath.Join(filepath.Dir(file), "."+filepath.Base(file)+".lock")
}

// ShareVia sends every record to the workers' shared stream as well.
func (l *Log) ShareVia(s Stream) {
	if l != nil {
		l.stream = s
	}
}

// Path is the worker's own file.
func (l *Log) Path() string {
	if l == nil {
		return ""
	}
	return l.file
}

// Dropped counts records that could not be written.
func (l *Log) Dropped() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped
}

// Add writes a record: at once, under a lock, as audit records are few
// and each one matters.
func (l *Log) Add(e Entry) {
	if l == nil {
		return
	}
	if e.ID == "" {
		e.ID = newID()
	}
	if e.Node == "" {
		e.Node = l.opt.Node
	}
	line, err := encode(e)
	if err != nil {
		l.mu.Lock()
		l.dropped++
		l.mu.Unlock()
		return
	}
	if l.stream != nil {
		l.stream.Add(line[:len(line)-1])
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(line)) > int64(l.opt.MaxSizeMB)<<20 && l.size > 0 {
		l.rotate()
	}
	n, err := l.f.Write(line)
	l.size += int64(n)
	if err != nil {
		l.dropped++
	}
}

// encode makes one line of a record, cutting the fields of one too long.
func encode(e Entry) ([]byte, error) {
	b, err := marshal(e)
	if err != nil {
		return nil, err
	}
	if len(b) > maxLine {
		e.Fields = map[string]any{"truncated": true}
		if b, err = marshal(e); err != nil {
			return nil, err
		}
	}
	return append(b, '\n'), nil
}

// marshal is json.Marshal without escaping <, > and &: a search for a
// path finds it in the line as typed.
func marshal(e Entry) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// rotate keeps the full file as file.1 and starts a new one; an older .1
// goes. Where the rename fails the file grows on, rather than losing what
// comes.
func (l *Log) rotate() {
	if err := l.f.Close(); err != nil {
		l.dropped++
	}
	if err := os.Rename(l.file, l.file+".1"); err != nil {
		f, err := os.OpenFile(l.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err == nil {
			l.f = f
		}
		return
	}
	f, err := os.OpenFile(l.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_TRUNC, 0o640)
	if err != nil {
		// Nowhere to write: what follows counts as dropped until a restart.
		l.dropped++
		if dn, derr := os.OpenFile(os.DevNull, os.O_WRONLY, 0); derr == nil {
			l.f = dn
		}
		return
	}
	l.f, l.size = f, 0
}

// Close closes the file and lets the lock go.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.f.Close()
	l.unlock()
	return err
}
