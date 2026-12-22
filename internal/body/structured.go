package body

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// json follows a JSON document: nesting depth and object keys. Keys are
// matched decoded ("__proto__" is __proto__). NUL bytes cannot occur in
// UTF-8 JSON (a control character in a string must be escaped); they mean
// UTF-16 or UTF-32, which Jackson detects and body-parser decodes on a
// charset, and which this scanner would misread: a code unit with a 0x22
// byte (U+0122 is 22 01) ends a string early here and hides every key after
// it.
func (in *Inspector) json(p []byte) {
	if i := bytes.IndexByte(p, 0); i >= 0 {
		in.json(p[:i]) // what comes before first, as in xml
		in.fail("json_encoding", "JSON with NUL bytes (UTF-16 or UTF-32), which tempeh cannot inspect")
		return
	}
	for i := 0; i < len(p) && in.err == nil; i++ {
		if in.inString {
			if !in.escape {
				j := bytes.IndexAny(p[i:], `"\`)
				if j < 0 {
					in.stringBytes(p[i:])
					return
				}
				in.stringBytes(p[i : i+j])
				i += j
			} else {
				in.escape = false
				in.stringBytes(p[i : i+1])
				continue
			}
			if p[i] == '\\' {
				in.escape = true
				in.stringBytes(p[i : i+1])
				continue
			}
			in.inString = false
			if in.inKey {
				in.inKey = false
				in.endKey()
			} else {
				in.endValue()
			}
			continue
		}
		switch c := p[i]; c {
		case '"':
			in.inString = true
			if in.expectKey {
				in.inKey, in.expectKey = true, false
				in.name = in.name[:0]
			} else {
				in.inScalar = true
			}
		case '{', '[':
			if in.values && len(in.keys) == len(in.stack) && len(in.keys) < maxKeyLevels {
				if in.secret == 0 && in.found.Password(in.key()) {
					in.secret = len(in.stack) + 1
				}
				in.keys = append(in.keys, in.key()) // a list's values are under its key
			}
			in.stack = append(in.stack, c)
			in.nest(len(in.stack), "JSON")
			in.expectKey = c == '{'
		case '}', ']':
			if len(in.stack) > 0 {
				in.stack = in.stack[:len(in.stack)-1]
			}
			if len(in.keys) > len(in.stack) {
				in.keys = in.keys[:len(in.stack)]
			}
			if in.secret > len(in.stack) {
				in.secret = 0
			}
			in.expectKey = false
		case ',':
			in.expectKey = len(in.stack) > 0 && in.stack[len(in.stack)-1] == '{'
		case ':':
			in.expectKey = false
		}
	}
}

func (in *Inspector) stringBytes(b []byte) {
	switch {
	case in.err != nil:
	case in.inKey:
		in.appendName(b)
	default:
		in.valueBytes(b)
	}
}

// key is the key the JSON value at hand is under.
func (in *Inspector) key() string {
	if len(in.keys) == 0 {
		return ""
	}
	return in.keys[len(in.keys)-1]
}

func (in *Inspector) endKey() {
	raw := in.name
	var key string
	if json.Unmarshal(append(append([]byte{'"'}, raw...), '"'), &key) != nil {
		key = string(raw)
	}
	in.name = in.name[:0]
	if n := len(in.keys); n > 0 && n == len(in.stack) {
		in.keys[n-1] = key
	}
	in.field(key, false)
}

// nest records the nesting depth of a JSON or XML document.
func (in *Inspector) nest(depth int, what string) {
	in.info.Depth = max(in.info.Depth, depth)
	if m := in.lim.MaxNesting; m > 0 && depth > m {
		in.fail("max_nesting", "%s nested more than %d deep (limits.body.max_nesting)", what, m)
	}
}

type xmlState int

const (
	xText    xmlState = iota
	xLT               // after '<'
	xBang             // after "<!"
	xTag              // in a start tag
	xEndTag           // in an end tag
	xComment          // <!-- ... -->
	xCDATA            // <![CDATA[ ... ]]>
	xPI               // <? ... ?>
	xDecl             // <!DOCTYPE ...> (allowed)
)

// Terminators, as the low bytes of Inspector.win.
const (
	endComment = uint32('-')<<16 | uint32('-')<<8 | '>'
	endCDATA   = uint32(']')<<16 | uint32(']')<<8 | '>'
	endPI      = uint32('?')<<8 | '>'
)

// xml follows an XML document: element nesting and names, and document
// type declarations, the carriers of XXE and entity expansion ("billion
// laughs"). NUL bytes cannot occur in XML 1.0; they mean UTF-16 or UTF-32,
// which parsers detect and this scanner would misread.
func (in *Inspector) xml(p []byte) {
	if i := bytes.IndexByte(p, 0); i >= 0 {
		// What comes before the NUL first: a violation there is the one
		// a body sent byte by byte reports, and the trace must not depend
		// on how the client cut its writes.
		in.xml(p[:i])
		in.fail("xml_encoding", "XML with NUL bytes (UTF-16 or UTF-32), which tempeh cannot inspect")
		return
	}
	for i := 0; i < len(p) && in.err == nil; i++ {
		c := p[i]
		in.win = in.win<<8 | uint32(c)
		switch in.xs {
		case xText:
			j := bytes.IndexByte(p[i:], '<')
			if j < 0 {
				return
			}
			i += j
			in.xs = xLT
		case xLT:
			in.win, in.quote = 0, 0
			switch c {
			case '?':
				in.xs = xPI
			case '/':
				in.xs = xEndTag
			case '!':
				in.xs, in.mark = xBang, in.mark[:0]
			default:
				in.xs, in.prev, in.nameDone = xTag, c, false
				in.name = append(in.name[:0], c)
			}
		case xBang:
			in.mark = append(in.mark, c)
			m := string(in.mark)
			switch {
			case m == "--":
				in.xs, in.win = xComment, 0
			case m == "[CDATA[":
				in.xs, in.win = xCDATA, 0
			case strings.HasPrefix("--", m) || strings.HasPrefix("[CDATA[", m):
			case !in.lim.AllowXMLDTD:
				in.fail("xml_dtd", "XML document type declaration (<!%s...): XXE and entity expansion (limits.body.allow_xml_dtd)", short(strings.ToUpper(m)))
			default:
				in.xs, in.declOpen = xDecl, 0
				i-- // c belongs to the declaration
			}
		case xComment:
			if in.win&0xffffff == endComment {
				in.xs = xText
			}
		case xCDATA:
			if in.win&0xffffff == endCDATA {
				in.xs = xText
			}
		case xPI:
			if in.win&0xffff == endPI {
				in.xs = xText
			}
		case xDecl:
			switch {
			case in.quote != 0:
				if c == in.quote {
					in.quote = 0
				}
			case c == '"' || c == '\'':
				in.quote = c
			case c == '[':
				in.declOpen++
			case c == ']':
				in.declOpen--
			case c == '>' && in.declOpen <= 0:
				in.xs = xText
			}
		case xEndTag, xTag:
			if in.quote != 0 {
				if c == in.quote {
					in.quote = 0
				}
				continue
			}
			if in.xs == xTag && !in.nameDone {
				if isSpace(c) || c == '/' || c == '>' {
					in.nameDone = true
					name := string(in.name)
					in.name = in.name[:0]
					in.field(name, false)
					if in.err != nil {
						return
					}
				} else if len(in.name) < maxKeptName {
					in.name = append(in.name, c)
				}
			}
			switch {
			case c == '"' || c == '\'':
				in.quote = c
			case c == '>':
				switch {
				case in.xs == xEndTag:
					in.xdepth = max(in.xdepth-1, 0)
				case in.prev != '/':
					in.xdepth++
					in.nest(in.xdepth, "XML")
				}
				in.xs = xText
			case !isSpace(c):
				in.prev = c
			}
		}
	}
}

// inflater decompresses a gzip or deflate body for inspection. The body
// arrives in pieces (Write) while gzip reads from a stream, so a goroutine
// connects the two.
type inflater struct {
	pw   *io.PipeWriter
	done chan struct{}
	once sync.Once
	ok   bool // the stream ended cleanly
	// released: the rest of the body will not come (Release), so a stream
	// that ends early is no fault of the client's.
	released atomic.Bool
	in       atomic.Int64 // compressed bytes written so far
}

// A body that decompresses to more than maxRatio times what was sent of it
// is a decompression bomb: form, JSON and XML compress some 5 to 20 times,
// a bomb 1000 times, and every byte of it would be inflated and scanned.
// Up to ratioFloor decompressed, any ratio goes.
const (
	maxRatio   = 100
	ratioFloor = 1 << 20
)

func (in *Inspector) startInflate(enc string) {
	pr, pw := io.Pipe()
	f := &inflater{pw: pw, done: make(chan struct{})}
	in.inflate = f
	// A small compressed body can expand to gigabytes; bound the work.
	limit := max(int64(in.lim.MaxSize), 64<<20)
	go func() {
		defer close(f.done)
		defer pr.Close() // a later write fails instead of blocking
		var zr io.Reader
		var err error
		if enc == "deflate" {
			zr, err = zlib.NewReader(pr)
		} else {
			zr, err = gzip.NewReader(pr)
		}
		if err != nil {
			// Not what Content-Encoding says. Whatever the upstream makes of
			// it (raw deflate, say), tempeh hasn't seen it: refuse it.
			in.mu.Lock()
			in.fail("encoding", "body is not valid %s", enc)
			in.mu.Unlock()
			return
		}
		buf := make([]byte, 32<<10)
		var total int64
		for {
			n, rerr := zr.Read(buf)
			total += int64(n)
			in.mu.Lock()
			if total > limit {
				in.fail("max_size", "decompressed body larger than %s", human(limit))
			} else if total > ratioFloor && total > maxRatio*f.in.Load() {
				in.fail("compression", "body decompresses to more than %d times its size", maxRatio)
			} else if n > 0 && in.err == nil {
				in.scan(buf[:n])
			}
			stop := in.err != nil
			in.mu.Unlock()
			if stop {
				return
			}
			if rerr != nil {
				f.ok = rerr == io.EOF
				if !f.ok && !f.released.Load() {
					in.mu.Lock()
					in.fail("encoding", "body is not valid %s: %v", enc, rerr)
					in.mu.Unlock()
				}
				return
			}
		}
	}()
}

func (f *inflater) write(p []byte) {
	f.in.Add(int64(len(p)))
	f.pw.Write(p) // fails once the goroutine stopped; nothing left to inspect then
}

// settle waits until the goroutine is done with what was written, so that
// what was seen of a body does not depend on timing: an empty write to the
// pipe returns once it comes for more. (The decompressor may still hold up
// to 32 KB back.) Once per body: gzip gives up after a hundred empty reads.
func (f *inflater) settle() { f.pw.Write(nil) }

// close ends the compressed stream and waits for the goroutine.
func (f *inflater) close() {
	f.once.Do(func() { f.pw.Close() })
	<-f.done
}
