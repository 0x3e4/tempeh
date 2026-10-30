package events

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

// Scan reads the events logged since since, by this worker and the others
// sharing its directory, from the files on disk (rotated ones included). It
// goes file by file, not in time order, and stops when fn returns false or
// ctx ends. Lines it cannot read (a worker writing one right now) are
// skipped. It returns the number of events passed to fn.
func (l *Log) Scan(ctx context.Context, since time.Time, fn func(*Event) bool) (int, error) {
	n := 0
	if l.stream != nil {
		// The others' decisions, as far back as the stream reaches.
		p := &streamPager{l: l, start: cluster.From(since)}
		for {
			ev, err := p.next(ctx)
			if err != nil {
				return n, err
			}
			if ev == nil {
				break
			}
			n++
			if !fn(ev) {
				return n, nil
			}
		}
	}
	if !l.ownFile() {
		return n, nil
	}
	files := []string{l.file + ".1", l.file}
	if l.stream == nil {
		for _, f := range l.peerFiles() {
			files = append(files, f+".1", f)
		}
	}
	for _, path := range files {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return n, err
		}
		if st, err := f.Stat(); err == nil && st.ModTime().Before(since) {
			f.Close() // nothing written since
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for lines := 0; sc.Scan(); lines++ {
			if lines%1024 == 0 && ctx.Err() != nil {
				f.Close()
				return n, ctx.Err()
			}
			var ev Event
			if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Request.Time.Before(since) {
				continue
			}
			n++
			if !fn(&ev) {
				f.Close()
				return n, nil
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return n, err
		}
	}
	return n, nil
}
