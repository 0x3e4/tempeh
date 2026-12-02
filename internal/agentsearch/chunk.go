package agentsearch

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// maxChunk is about a thousand tokens of text, four bytes a token.
const maxChunk = 4000

// Chunks splits a page's Markdown into pieces under its headings: a
// heading starts a piece, and a piece longer than maxChunk ends at a
// paragraph. Each piece names the headings it stands under.
func Chunks(url, title, body string) []Chunk {
	var out []Chunk
	var heads [6]string
	var cur []string
	size := 0
	inFence := ""
	heading := func() string {
		var hs []string
		for _, h := range heads {
			if h != "" {
				hs = append(hs, h)
			}
		}
		return strings.Join(hs, " > ")
	}
	flush := func() {
		text := strings.TrimSpace(strings.Join(cur, "\n"))
		cur, size = nil, 0
		if text != "" {
			out = append(out, Chunk{URL: url, Title: cutText(title, 300), Heading: cutText(heading(), 1000), Text: text})
		}
	}
	for _, line := range splitLong(strings.Split(body, "\n")) {
		t := strings.TrimSpace(line)
		if f := fenceOf(t); f != "" {
			switch {
			case inFence == "":
				inFence = f
			case strings.HasPrefix(t, inFence) && strings.Trim(t, "`~") == "":
				inFence = ""
			}
		}
		if inFence == "" && strings.HasPrefix(t, "#") {
			level := len(t) - len(strings.TrimLeft(t, "#"))
			if level >= 1 && level <= 6 && len(t) > level && t[level] == ' ' {
				flush()
				heads[level-1] = strings.TrimSpace(t[level:])
				for i := level; i < len(heads); i++ {
					heads[i] = ""
				}
				continue
			}
		}
		// A long piece ends at a paragraph, never inside a code block.
		if size > maxChunk && t == "" && inFence == "" {
			flush()
			continue
		}
		cur = append(cur, line)
		size += len(line) + 1
		if size > 4*maxChunk { // one paragraph without end: cut
			flush()
		}
	}
	flush()
	return out
}

// fenceOf is the fence a line opens or closes a code block with ("```",
// "~~~~"), or "".
func fenceOf(t string) string {
	for _, c := range []string{"`", "~"} {
		n := len(t) - len(strings.TrimLeft(t, c))
		if n >= 3 {
			return strings.Repeat(c, n)
		}
	}
	return ""
}

// Bounds on what a host's index holds.
const (
	MaxChunks = 100_000
	maxStored = 64 << 20 // bytes of text a host's index holds
)

// Save writes a host's chunks to path, gzipped JSON lines, whole or not
// at all.
func Save(path string, chunks []Chunk) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".agent-search-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	zw := gzip.NewWriter(f)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false) // <, > and & as they are: the size Load bounds is the text's
	for _, c := range chunks {
		if err := enc.Encode(c); err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads what Save wrote, within the bounds of an index.
func Load(path string) ([]Chunk, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	// The text Crawl keeps, with each chunk's address and JSON's quoting:
	// a few times maxStored at most.
	sc := bufio.NewScanner(io.LimitReader(zr, 4*maxStored))
	sc.Buffer(make([]byte, 64<<10), 1<<20) // a chunk is at most 4*maxChunk and its headings, JSON writing a character as six at most
	var out []Chunk
	bad := 0
	for sc.Scan() && len(out) < MaxChunks {
		var c Chunk
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			bad++ // a line cut short or changed: the others stay
			continue
		}
		out = append(out, c)
	}
	if err := sc.Err(); err != nil && len(out) == 0 {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(out) == 0 && bad > 0 {
		return nil, errors.New(path + ": no chunk reads")
	}
	return out, nil
}

// splitLong cuts a line longer than a chunk at its spaces (a paragraph
// written on one line), so no chunk outgrows its bound.
func splitLong(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		for len(l) > maxChunk {
			cut := strings.LastIndexByte(l[:maxChunk], ' ')
			if cut < maxChunk/2 {
				cut = maxChunk
				for cut > 0 && !utf8.RuneStart(l[cut]) {
					cut--
				}
			}
			out = append(out, l[:cut], "")
			l = strings.TrimLeft(l[cut:], " ")
		}
		out = append(out, l)
	}
	return out
}
