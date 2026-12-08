package body

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/0x3e4/tempeh/internal/engine"
)

const (
	maxNames          = 32       // field names kept for rules and the event log
	maxKeptName       = 128      // bytes kept of each of them
	maxNameBytes      = 4 << 10  // a longer urlencoded field name is a violation
	maxPartHeaderSize = 16 << 10 // header block of one multipart part
)

// Violation is a body that exceeds a limit.
type Violation struct {
	Limit  string // the limit's key: max_depth, deny_fields, ...
	Detail string
}

func (v *Violation) Error() string { return "request body: " + v.Detail }

type kind int

const (
	none kind = iota
	form
	multipart
	jsonKind
	xmlKind
)

type mpState int

const (
	stContent  mpState = iota // part content, or the preamble before the first boundary
	stBoundary                // the rest of a boundary line
	stHeaders                 // the header lines of a part
)

// Inspector follows one request body. Write feeds it the body in order and
// reports the first violation; Info and Err may be called from another
// goroutine (the reverse proxy reads the body on its own).
//
// Multipart bodies are read the way PHP reads them, which is more lenient
// than RFC 7578: a boundary is "\n--boundary" anywhere, with or without a
// CR, and everything after it, the last one included, is parsed as a part.
// Parsing more strictly than the backend would let a body hide parts from
// the limits.
type Inspector struct {
	mu       sync.Mutex
	lim      *Limits
	info     engine.BodyInfo
	err      *Violation
	kind     kind
	size     int64
	formSize int64

	// multipart
	delim    []byte // "\n--" + boundary
	state    mpState
	buf      []byte // bytes not consumed yet
	line     []byte // header line so far
	hdrSize  int    // header bytes of the current part
	hdrLines int
	cd       []byte // the part's Content-Disposition value (the first one)
	inCD     bool   // the last header line was that Content-Disposition
	isValue  bool   // the current part is a form value, not a file

	// urlencoded; JSON keys
	name    []byte
	inValue bool

	// JSON
	stack     []byte // '{' or '[' per open level
	inString  bool
	escape    bool
	expectKey bool
	inKey     bool

	// XML
	xs       xmlState
	mark     []byte // after "<!"
	quote    byte
	prev     byte   // last non-space byte in a tag
	win      uint32 // last bytes, for "-->", "]]>" and "?>"
	declOpen int    // '[' nesting in a document type declaration
	xdepth   int
	nameDone bool

	inflate *inflater // compressed bodies are inspected decompressed
	closed  bool
}

// NewInspector starts inspecting a body with the given request headers
// and declared length (-1: none).
func NewInspector(h http.Header, length int64, lim *Limits) *Inspector {
	in := &Inspector{lim: lim}
	in.info.Length = length
	ct := h.Get("Content-Type")
	in.info.Type = typeOf(ct)
	if lim.Mode == Off {
		return in
	}
	if m := int64(lim.MaxSize); m > 0 && length > m {
		in.fail("max_size", "Content-Length %d larger than %s (limits.body.max_size)", length, human(m))
	}
	switch in.info.Type {
	case "form":
		in.kind = form
	case "multipart":
		// Without a boundary PHP does not parse the body at all.
		if b, ok := boundary(ct); ok {
			in.kind = multipart
			in.delim = []byte("\n--" + b)
			in.buf = []byte{'\n'} // the body may start with a boundary
		}
	case "json":
		in.kind = jsonKind
	case "xml":
		in.kind = xmlKind
	}
	if in.kind != none {
		// Servers that decompress request bodies (Express does by default)
		// parse what tempeh would not see compressed.
		switch enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))); enc {
		case "", "identity":
		case "gzip", "x-gzip", "deflate":
			in.startInflate(enc)
		default:
			in.fail("encoding", "body in Content-Encoding %s, which tempeh cannot inspect", short(enc))
		}
	}
	return in
}

// Write inspects the next bytes of the body.
func (in *Inspector) Write(p []byte) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.err != nil || in.lim.Mode == Off || len(p) == 0 {
		return in.result()
	}
	in.size += int64(len(p))
	if m := int64(in.lim.MaxSize); m > 0 && in.size > m {
		in.fail("max_size", "larger than %s (limits.body.max_size)", human(m))
		return in.result()
	}
	if f := in.inflate; f != nil {
		// The decompressing goroutine scans under the lock.
		in.mu.Unlock()
		f.write(p)
		in.mu.Lock()
		return in.result()
	}
	in.scan(p)
	return in.result()
}

// scan inspects body bytes (decompressed, if they were compressed).
func (in *Inspector) scan(p []byte) {
	switch in.kind {
	case form:
		in.formSize += int64(len(p))
		in.checkFormSize()
		in.form(p)
	case multipart:
		in.multipart(p)
	case jsonKind:
		in.json(p)
	case xmlKind:
		in.xml(p)
	}
}

// Close marks the end of the body, or of the request: it must be called
// either way, so a decompressing goroutine ends. It may be called again.
func (in *Inspector) Close() error {
	if f := in.inflate; f != nil {
		f.close()
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.closed {
		return in.result()
	}
	in.closed = true
	if in.err == nil && in.kind == form && len(in.name) > 0 {
		in.endName()
	}
	if in.err == nil && (in.inflate == nil || in.inflate.ok) {
		in.info.Complete = true // not for a truncated or corrupt compressed body
	}
	return in.result()
}

// Release ends a decompressing goroutine when the rest of the body will
// not be read (the request was blocked, or the upstream answered early).
func (in *Inspector) Release() {
	if f := in.inflate; f != nil {
		f.released.Store(true)
		f.close()
	}
}

// Info returns what the inspector has seen so far.
func (in *Inspector) Info() engine.BodyInfo {
	in.mu.Lock()
	defer in.mu.Unlock()
	info := in.info
	info.Fields = slices.Clone(info.Fields)
	return info
}

// Err returns the first violation, or nil.
func (in *Inspector) Err() *Violation {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.err
}

// Refuse records a violation found outside the inspector's own reading (a
// gRPC message tempeh cannot decompress), unless one came first, and
// returns the first.
func (in *Inspector) Refuse(limit, detail string) *Violation {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.fail(limit, "%s", detail)
	return in.err
}

func (in *Inspector) result() error {
	if in.err == nil {
		return nil
	}
	return in.err
}

func (in *Inspector) fail(limit, format string, args ...any) {
	if in.err == nil {
		in.err = &Violation{Limit: limit, Detail: fmt.Sprintf(format, args...)}
	}
	in.buf, in.line, in.name, in.cd = nil, nil, nil, nil
}

func (in *Inspector) checkFormSize() {
	if m := int64(in.lim.MaxFormSize); m > 0 && in.formSize > m {
		in.fail("max_form_size", "form data larger than %s (limits.body.max_form_size)", human(m))
	}
}

// field counts a form field or file part and checks its name. The name is
// kept first, so a trace shows the one that broke a limit.
func (in *Inspector) field(name string, file bool) {
	l := in.lim
	if len(in.info.Fields) < maxNames {
		kept := name
		if len(kept) > maxKeptName {
			kept = kept[:maxKeptName]
		}
		if !slices.Contains(in.info.Fields, kept) {
			in.info.Fields = append(in.info.Fields, kept)
		}
	}
	in.info.FieldCount++
	if l.MaxFields > 0 && in.info.FieldCount > l.MaxFields && (in.kind == form || in.kind == multipart) {
		in.fail("max_fields", "more than %d form fields (limits.body.max_fields)", l.MaxFields)
		return
	}
	if file {
		in.info.Files++
		if l.MaxFiles > 0 && in.info.Files > l.MaxFiles {
			in.fail("max_files", "more than %d file parts (limits.body.max_files)", l.MaxFiles)
			return
		}
	}
	if in.kind == form || in.kind == multipart {
		depth := strings.Count(name, "[")
		in.info.Depth = max(in.info.Depth, depth)
		if l.MaxDepth > 0 && depth > l.MaxDepth {
			in.fail("max_depth", "field name nested %d deep (limits.body.max_depth %d)", depth, l.MaxDepth)
			return
		}
	}
	if l.denied(name) {
		in.fail("deny_fields", "field %q is not accepted (limits.body.deny_fields)", short(name))
	}
}

// form follows an application/x-www-form-urlencoded body.
func (in *Inspector) form(p []byte) {
	for len(p) > 0 && in.err == nil {
		if in.inValue {
			i := bytes.IndexByte(p, '&')
			if i < 0 {
				return
			}
			p, in.inValue = p[i+1:], false
			continue
		}
		i := bytes.IndexAny(p, "&=")
		if i < 0 {
			in.appendName(p)
			return
		}
		in.appendName(p[:i])
		if in.err != nil {
			return
		}
		in.endName()
		p, in.inValue = p[i+1:], p[i] == '='
	}
}

func (in *Inspector) appendName(b []byte) {
	if len(in.name)+len(b) > maxNameBytes {
		in.fail("field_name", "field name longer than %s", human(maxNameBytes))
		return
	}
	in.name = append(in.name, b...)
}

func (in *Inspector) endName() {
	name := engine.Decode(string(in.name))
	in.name = in.name[:0]
	if name != "" { // PHP skips fields without a name
		in.field(name, false)
	}
}

// multipart follows a multipart/form-data body.
func (in *Inspector) multipart(p []byte) {
	in.buf = append(in.buf, p...)
	b := in.buf
	for in.err == nil && len(b) > 0 {
		switch in.state {
		case stContent:
			i := bytes.Index(b, in.delim)
			if i < 0 {
				// Keep what could be the start of a boundary.
				if keep := len(in.delim) - 1; len(b) > keep {
					in.content(len(b) - keep)
					b = b[len(b)-keep:]
				}
				in.buf = append(in.buf[:0], b...)
				return
			}
			in.content(i)
			b = b[i+len(in.delim):]
			in.newPart()
			in.state = stBoundary
		case stBoundary, stHeaders:
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				in.header(len(b))
				if in.state == stHeaders && in.err == nil {
					in.line = append(in.line, b...)
				}
				b = nil
				break
			}
			in.header(i + 1)
			if in.err != nil {
				break
			}
			if in.state == stBoundary {
				in.state = stHeaders // whatever follows the boundary on its line is ignored
			} else {
				line := append(in.line, b[:i]...)
				in.headerLine(bytes.TrimSuffix(line, []byte{'\r'}))
				in.line = line[:0]
			}
			b = b[i+1:]
		}
	}
	if in.err == nil {
		in.buf = append(in.buf[:0], b...)
	}
}

// content accounts for n bytes of part content.
func (in *Inspector) content(n int) {
	if in.isValue {
		in.formSize += int64(n)
		in.checkFormSize()
	}
}

func (in *Inspector) newPart() {
	in.hdrSize, in.hdrLines, in.cd, in.inCD, in.isValue = 0, 0, nil, false, false
}

// header accounts for n bytes of a part's header block.
func (in *Inspector) header(n int) {
	in.hdrSize += n
	if in.hdrSize > maxPartHeaderSize {
		in.fail("max_part_headers", "multipart part headers larger than %s", human(maxPartHeaderSize))
	}
}

// headerLine handles one header line of a part, as PHP's
// multipart_buffer_headers does.
func (in *Inspector) headerLine(line []byte) {
	if i := bytes.IndexByte(line, 0); i >= 0 {
		line = line[:i] // PHP works on C strings
	}
	if len(line) == 0 {
		in.endHeaders()
		return
	}
	in.hdrLines++
	in.info.PartHeaders = max(in.info.PartHeaders, in.hdrLines)
	if m := in.lim.MaxPartHeaders; m > 0 && in.hdrLines > m {
		in.fail("max_part_headers", "more than %d header lines in a multipart part (limits.body.max_part_headers)", m)
		return
	}
	// A line starting with white space, or without a colon, continues the
	// previous header.
	key, value, isHeader := bytes.Cut(line, []byte{':'})
	if isSpace(line[0]) || !isHeader {
		if in.inCD {
			in.cd = append(in.cd, line...)
		}
		return
	}
	in.inCD = false
	if in.cd == nil && bytes.EqualFold(key, []byte("Content-Disposition")) {
		in.cd = append([]byte{}, bytes.TrimLeftFunc(value, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })...)
		in.inCD = true
	}
}

func (in *Inspector) endHeaders() {
	in.state = stContent
	if in.cd == nil {
		return // no Content-Disposition: PHP ignores the part
	}
	name, hasName, hasFile := disposition(string(in.cd))
	switch {
	case hasFile:
		in.field(name, true)
	case hasName:
		in.field(name, false)
		in.isValue = true
	}
}

// disposition reads the name and filename parameters of a
// Content-Disposition value like PHP: quotes with backslash escapes, the
// last occurrence of a parameter wins, keys compared without case.
func disposition(cd string) (name string, hasName, hasFile bool) {
	for cd != "" {
		var pair string
		pair, cd = getword(cd, ';')
		cd = strings.TrimLeftFunc(cd, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
		if !strings.Contains(pair, "=") {
			continue
		}
		key, value := getword(pair, '=')
		switch strings.ToLower(key) {
		case "name":
			name, hasName = getwordConf(value), true
		case "filename":
			hasFile = true
		}
	}
	return name, hasName, hasFile
}

// getword is PHP's php_ap_getword: s up to the first stop outside quotes,
// and the rest after any run of stops.
func getword(s string, stop byte) (word, rest string) {
	i := 0
	for i < len(s) && s[i] != stop {
		q := s[i]
		i++
		if q != '"' && q != '\'' {
			continue
		}
		for i < len(s) && s[i] != q {
			if s[i] == '\\' && i+1 < len(s) && s[i+1] == q {
				i++
			}
			i++
		}
		if i < len(s) {
			i++
		}
	}
	word, rest = s[:i], s[i:]
	return word, strings.TrimLeft(rest, string(stop))
}

// getwordConf is PHP's php_ap_getword_conf: an optionally quoted value
// with backslash escapes.
func getwordConf(s string) string {
	s = strings.TrimLeftFunc(s, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
	var quote byte
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		quote, s = s[0], s[1:]
	} else if i := strings.IndexFunc(s, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) }); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	for i := 0; i < len(s) && (quote == 0 || s[i] != quote); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || (quote != 0 && s[i+1] == quote)) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// typeOf classifies a Content-Type the way PHP picks a body parser: the
// media type, up to the first ';', ',' or space, without case.
func typeOf(ct string) string {
	mt := ct
	if i := strings.IndexAny(mt, ";, "); i >= 0 {
		mt = mt[:i]
	}
	mt = strings.ToLower(mt)
	switch {
	case mt == "application/x-www-form-urlencoded":
		return "form"
	case mt == "multipart/form-data":
		return "multipart"
	case strings.Contains(mt, "json"):
		return "json"
	case mt == "text/xml" || mt == "application/xml" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+xml"):
		return "xml" // not image/svg+xml: uploaded drawings often carry a DOCTYPE
	case strings.HasPrefix(mt, "text/"):
		return "text"
	}
	return "other"
}

// boundary extracts the multipart boundary like PHP's rfc1867 parser: the
// first "boundary" (case-sensitive, else without case), then '=' and the
// value, quoted or up to ',' or ';'.
func boundary(ct string) (string, bool) {
	i := strings.Index(ct, "boundary")
	if i < 0 {
		i = strings.Index(lowerASCII(ct), "boundary")
	}
	if i < 0 {
		return "", false
	}
	_, b, ok := strings.Cut(ct[i:], "=")
	if !ok {
		return "", false
	}
	if strings.HasPrefix(b, `"`) {
		end := strings.IndexByte(b[1:], '"')
		if end < 0 {
			return "", false
		}
		return b[1 : 1+end], true
	}
	if end := strings.IndexAny(b, ",;"); end >= 0 {
		b = b[:end]
	}
	return b, true
}

// lowerASCII lowercases ASCII letters only, so byte offsets stay valid.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func short(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

func human(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}
