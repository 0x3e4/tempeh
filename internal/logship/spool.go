package logship

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// spool is an output's queue on disk (Output.SpoolMB). Records are appended
// to segment files in order; the sender reads them from there, and a record
// is forgotten only once it was delivered, or given up as undeliverable. A
// destination that is down for a while, or a restart, loses nothing until
// the spool is full; then the oldest records go. Delivery is at least once:
// what was sent just before a failure or a crash can come twice.
type spool struct {
	dir     string
	max     int64 // bytes on disk at most
	segSize int64 // a segment is closed beyond this

	mu       sync.Mutex
	segs     []*segment // oldest first; the last is written to
	w        *os.File   // the last segment
	bytes    int64
	next     uint64 // the next record's number
	done     pos    // every record before it was delivered or given up
	read     pos    // the next record to hand out
	inflight []pos  // where each handed-out record ends, oldest first
	r        *os.File
	br       *bufio.Reader
	saved    time.Time // when done was last written to disk
	wake     chan struct{}
}

// segment is one file of the spool, named by its first record's number.
type segment struct {
	first   uint64
	records uint64
	size    int64
}

func (s *segment) end() uint64 { return s.first + s.records }

// pos is a place in the spool: the record seq starts at byte off of the
// segment whose first record is seg.
type pos struct {
	seg uint64
	off int64
	seq uint64
}

const posFile = "position"

func segName(first uint64) string { return fmt.Sprintf("%020d.log", first) }

// openSpool opens (or creates) the spool in dir. Records left by an earlier
// run are handed out first.
func openSpool(dir string, limit int64) (*spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &spool{dir: dir, max: limit, segSize: min(max(limit/8, 64<<10), 64<<20), wake: make(chan struct{}, 1)}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name := e.Name()
		first, err := strconv.ParseUint(strings.TrimSuffix(name, ".log"), 10, 64)
		if err != nil || !strings.HasSuffix(name, ".log") || len(name) != 24 {
			continue
		}
		seg, err := scanSegment(filepath.Join(dir, name), first)
		if err != nil {
			return nil, err
		}
		if seg.records == 0 {
			os.Remove(filepath.Join(dir, name))
			continue
		}
		s.segs = append(s.segs, seg)
	}
	slices.SortFunc(s.segs, func(a, b *segment) int { return cmp.Compare(a.first, b.first) })
	// Segments that overlap (a crash between writing and naming cannot
	// cause it, a hand-copied file can) are read as far as they go.
	for _, seg := range s.segs {
		s.bytes += seg.size
		s.next = max(s.next, seg.end())
	}
	s.done = s.loadPos()
	if err := s.newSegment(); err != nil {
		return nil, err
	}
	s.read = s.done
	return s, nil
}

// scanSegment counts the complete records of a segment; a line a crash cut
// short is not one, and reading skips it.
func scanSegment(path string, first uint64) (*segment, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	seg := &segment{first: first}
	buf := make([]byte, 256<<10)
	var off int64
	for {
		n, err := f.Read(buf)
		for i := 0; i < n; i++ {
			if buf[i] == '\n' {
				seg.records++
				seg.size = off + int64(i) + 1
			}
		}
		off += int64(n)
		if err == io.EOF {
			return seg, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// loadPos reads where delivery stopped; without a usable position the
// spool starts at its oldest record.
func (s *spool) loadPos() pos {
	start := pos{seg: s.next, seq: s.next}
	if len(s.segs) > 0 {
		start = pos{seg: s.segs[0].first, seq: s.segs[0].first}
	}
	b, err := os.ReadFile(filepath.Join(s.dir, posFile))
	if err != nil {
		return start
	}
	var p pos
	if _, err := fmt.Sscanf(string(b), "%d %d %d", &p.seg, &p.off, &p.seq); err != nil {
		return start
	}
	for _, seg := range s.segs {
		if seg.first == p.seg && p.off <= seg.size && p.seq >= seg.first && p.seq <= seg.end() {
			return p
		}
	}
	if len(s.segs) == 0 || p.seq >= s.next {
		return pos{seg: s.next, seq: s.next}
	}
	return start
}

// savePos writes where delivery stopped; a crash between two saves sends
// at most a second's records again.
func (s *spool) savePos() error {
	tmp := filepath.Join(s.dir, posFile+".tmp")
	if err := os.WriteFile(tmp, fmt.Appendf(nil, "%d %d %d\n", s.done.seg, s.done.off, s.done.seq), 0o600); err != nil {
		return err
	}
	s.saved = time.Now()
	return os.Rename(tmp, filepath.Join(s.dir, posFile))
}

func (s *spool) newSegment() error {
	if s.w != nil {
		s.w.Close()
	}
	f, err := os.OpenFile(filepath.Join(s.dir, segName(s.next)), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	s.w = f
	s.segs = append(s.segs, &segment{first: s.next})
	return nil
}

// append writes n records, encoded in buf one per line. When the spool is
// full the oldest segments go; it reports how many undelivered records
// they held.
func (s *spool) append(buf []byte, n int) (dropped uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last := s.segs[len(s.segs)-1]; last.size >= s.segSize {
		if err := s.newSegment(); err != nil {
			return 0, err
		}
	}
	for s.bytes+int64(len(buf)) > s.max && len(s.segs) > 1 {
		dropped += s.dropOldest()
	}
	if _, err := s.w.Write(buf); err != nil {
		return dropped, err
	}
	last := s.segs[len(s.segs)-1]
	last.records += uint64(n)
	last.size += int64(len(buf))
	s.bytes += int64(len(buf))
	s.next += uint64(n)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return dropped, nil
}

// dropOldest removes the oldest segment, delivered or not.
func (s *spool) dropOldest() (dropped uint64) {
	seg := s.segs[0]
	if s.done.seq < seg.end() {
		dropped = seg.end() - s.done.seq
	}
	s.remove()
	if s.done.seg == seg.first {
		// Reading goes on after it. What was handed out may still be
		// acknowledged: an ack only ever covers the records handed out
		// last, so it clamps to what was handed out since.
		s.done = s.start()
		s.closeReader()
		s.read, s.inflight = s.done, nil
	}
	return dropped
}

// remove deletes the oldest segment.
func (s *spool) remove() {
	seg := s.segs[0]
	if s.r != nil && s.read.seg == seg.first {
		s.closeReader()
	}
	os.Remove(filepath.Join(s.dir, segName(seg.first)))
	s.bytes -= seg.size
	s.segs = s.segs[1:]
}

// start is the first record of the oldest segment.
func (s *spool) start() pos {
	return pos{seg: s.segs[0].first, seq: s.segs[0].first}
}

func (s *spool) segment(first uint64) *segment {
	for _, seg := range s.segs {
		if seg.first == first {
			return seg
		}
	}
	return nil
}

func (s *spool) closeReader() {
	if s.r != nil {
		s.r.Close()
	}
	s.r, s.br = nil, nil
}

// take hands out the next record, if one was written.
func (s *spool) take() (*Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.read.seq < s.next {
		seg := s.segment(s.read.seg)
		if seg == nil { // dropped meanwhile
			s.read = s.start()
			continue
		}
		last := seg == s.segs[len(s.segs)-1]
		if s.read.seq >= seg.end() && !last {
			s.closeReader()
			i := slices.Index(s.segs, seg)
			s.read = pos{seg: s.segs[i+1].first, seq: s.segs[i+1].first}
			continue
		}
		if s.br == nil {
			f, err := os.Open(filepath.Join(s.dir, segName(seg.first)))
			if err == nil {
				_, err = f.Seek(s.read.off, io.SeekStart)
			}
			if err != nil {
				// The file is gone or unreadable: skip what it held.
				if f != nil {
					f.Close()
				}
				if last {
					return nil, false
				}
				s.read.seq = seg.end()
				continue
			}
			s.r, s.br = f, bufio.NewReaderSize(f, 64<<10)
		}
		line, err := s.br.ReadBytes('\n')
		if err != nil {
			// The end of what was written: a line a crash cut short, or
			// the rest is not flushed yet (it always is, under the lock).
			s.closeReader()
			if last {
				return nil, false
			}
			s.read.seq = seg.end()
			continue
		}
		s.read.off += int64(len(line))
		s.read.seq++
		s.inflight = append(s.inflight, s.read)
		r, err := decodeRecord(line)
		if err != nil {
			r = &Record{Time: time.Now(), Stream: StreamApp, Level: slog.LevelWarn,
				Message: "a spooled log record could not be read", Fields: []Field{{"error", err.Error()}}}
		}
		return r, true
	}
	return nil, false
}

// ack forgets the n oldest handed-out records: they were delivered or
// given up.
func (s *spool) ack(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n = min(n, len(s.inflight))
	if n <= 0 {
		return
	}
	s.done = s.inflight[n-1]
	s.inflight = s.inflight[n:]
	for len(s.segs) > 1 && s.segs[0].end() <= s.done.seq {
		s.remove()
	}
	if s.segment(s.done.seg) == nil { // it ended where the segment did
		s.done = s.start()
	}
	if time.Since(s.saved) > time.Second {
		s.savePos()
	}
}

// rewind hands the records out again from the oldest not delivered.
func (s *spool) rewind() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeReader()
	s.read, s.inflight = s.done, nil
}

// unread is how many records were written and not handed out.
func (s *spool) unread() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next - s.read.seq
}

// pending is how many records wait on disk, and their size.
func (s *spool) pending() (uint64, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next - s.done.seq, s.bytes
}

// close writes where delivery stopped and syncs the files.
func (s *spool) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeReader()
	err := s.w.Sync()
	s.w.Close()
	return errors.Join(err, s.savePos())
}

// decodeRecord reads a record as appendJSON wrote it.
func decodeRecord(line []byte) (*Record, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	r := &Record{}
	for i := 0; dec.More(); i++ {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := t.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		var str string
		switch {
		case i == 0 && key == "time":
			if json.Unmarshal(raw, &str) == nil {
				if ts, err := time.Parse(time.RFC3339Nano, str); err == nil {
					r.Time = ts.Local()
				}
			}
		case i == 1 && key == "stream":
			json.Unmarshal(raw, &r.Stream)
		case i == 2 && key == "level":
			json.Unmarshal(raw, &str)
			r.Level, _ = ParseLevel(str)
		case i == 3 && key == "msg":
			json.Unmarshal(raw, &r.Message)
		case key == "full_message" && !dec.More():
			json.Unmarshal(raw, &r.Full) // written last
		default:
			r.Fields = append(r.Fields, Field{key, decodeValue(raw)})
		}
	}
	if r.Time.IsZero() || r.Stream == "" {
		return nil, errors.New("no time or stream")
	}
	return r, nil
}

// decodeValue turns a JSON value back into what a field holds: a string,
// a number, a bool, a string slice or map, or else the JSON as it is.
func decodeValue(raw json.RawMessage) any {
	switch raw[0] {
	case '"':
		var s string
		json.Unmarshal(raw, &s)
		return s
	case 't', 'f':
		return raw[0] == 't'
	case 'n':
		return nil
	case '[':
		var ss []string
		if json.Unmarshal(raw, &ss) == nil {
			return ss
		}
		var ns []int64 // a lookup's list of ports
		if json.Unmarshal(raw, &ns) == nil {
			return ns
		}
	case '{':
		var m map[string]string
		if json.Unmarshal(raw, &m) == nil {
			return m
		}
	default:
		n := json.Number(raw)
		if bytes.ContainsAny(raw, ".eE") {
			if _, err := n.Float64(); err == nil {
				return n // a float stays as it was written (3.0 is not 3)
			}
		}
		if i, err := n.Int64(); err == nil {
			return i
		}
		if f, err := n.Float64(); err == nil {
			return f
		}
	}
	return raw
}
