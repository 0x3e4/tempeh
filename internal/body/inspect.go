package body

import (
	"bytes"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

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
// than RFC 7578: a boundary is "--boundary" at the start of any line, with
// or without a CR, and everything after it, the last one included, is
// parsed as a part. The empty line that ends a part's headers also starts
// a line, so a boundary right after it opens the next part, as PHP's
// find_boundary reads it line by line. Where PHP, Go, busboy and Werkzeug
// would read a body differently, it is refused, as tempeh cannot follow
// each: a boundary anywhere but right after an LF, a line that starts
// with the boundary and goes on with anything but "--", odd part header
// lines (headerLine) and a part they would name differently (disposition).
// Parsing more strictly than the backend would let a body hide parts from
// the limits.
type Inspector struct {
	mu    sync.Mutex
	lim   *Limits
	info  engine.BodyInfo
	err   *Violation
	kind  kind
	sniff bool // Laravel reads this form, upload or XML as JSON
	// and the same, decompressed
	sniffInflated bool
	size          int64
	formSize      int64

	// multipart
	delim    []byte // "--" + boundary
	state    mpState
	buf      []byte // bytes not consumed yet
	line     []byte // header line so far
	hdrSize  int    // header bytes of the current part
	hdrLines int
	cd       []byte // the part's Content-Disposition value (the first one)
	ctype    []byte // its Content-Type value (the first one)
	after    bool   // the part is after the closing boundary
	formData bool   // multipart/form-data, which Werkzeug parses
	crlf     bool   // its boundary line ended in CRLF
	inCD     bool   // the last header line was that Content-Disposition
	isValue  bool   // the current part is a form value, not a file
	lead     bool   // buf starts with the LF that ended the part's headers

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

	// Values of a form, upload or JSON body, while CheckValues has them
	// looked at: one at a time, dropped once checked.
	values   bool
	found    engine.Injections
	val      []byte   // the current one so far, as sent
	valName  string   // the form field it belongs to
	keys     []string // JSON: the key each open level's values are under, for the first maxKeyLevels
	secret   int      // JSON: the level opened under a password's key, whose values are not looked at; 0: none
	inScalar bool     // JSON: in a string that is a value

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
	in.formData = mediaType(ct) == "multipart/form-data"
	if lim.Mode == Off {
		return in
	}
	if m := int64(lim.MaxSize); m > 0 && length > m {
		in.fail("max_size", "Content-Length %d larger than %s (limits.body.max_size)", length, human(m))
	}
	// Laravel reads the body as JSON, PHP and the rest as a form, upload
	// or XML: either reading would leave the other uninspected. Laravel
	// finds keys only in an object or array, which no such body starts
	// with, so the first byte decides (multipart/related names a JSON root
	// in its type parameter).
	if t := in.info.Type; (t == "form" || t == "multipart" || t == "xml") && laravelJSON(ct) {
		in.sniff = true
	}
	switch in.info.Type {
	case "form":
		in.kind = form
	case "multipart":
		// Without a boundary no backend parses the body at all; with two,
		// each would see other parts.
		switch b, ok, two := Boundary(ct); {
		case two:
			in.fail("multipart_boundary", "multipart boundary that backends read differently (%s)", short(b))
		case ok:
			in.kind = multipart
			in.delim = []byte("--" + b)
			in.buf = []byte{'\n'} // the body may start with a boundary
		}
	case "json":
		in.kind = jsonKind
	case "xml":
		in.kind = xmlKind
	}
	if in.kind != none || in.sniff {
		// Servers that decompress request bodies (Express does by default,
		// Apache in front of PHP with a DEFLATE input filter) parse what
		// tempeh would not see compressed.
		switch enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))); enc {
		case "", "identity":
		case "gzip", "x-gzip", "deflate":
			in.sniffInflated = in.sniff
			in.startInflate(enc)
		default:
			in.fail("encoding", "body in Content-Encoding %s, which tempeh cannot inspect", short(enc))
		}
	}
	return in
}

// CheckValues has the values of the body looked at for SQL and HTML that
// would break out of a query or run a script (engine.Injections), until
// StopValues. It must be called before the first Write.
func (in *Inspector) CheckValues() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.values = true
}

// StopValues ends that, with the value under way: what is found is what
// the rules can see, and what comes after them is not looked at.
func (in *Inspector) StopValues() {
	if f := in.inflate; f != nil {
		f.settle()
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.stopValues()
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
	if in.sniff {
		in.sniffJSON(p, &in.sniff) // as sent, as PHP reads it
		if in.err != nil {
			return in.result()
		}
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

// sniffJSON refuses a body Laravel would decode to keys: its first byte
// after whitespace opens a JSON object or array. on is cleared once the
// first such byte is seen.
func (in *Inspector) sniffJSON(p []byte, on *bool) {
	for _, c := range p {
		if isSpace(c) {
			continue
		}
		*on = false
		if c == '{' || c == '[' {
			in.fail("content_type", "JSON body under a %s Content-Type that also names JSON, which backends read differently", in.info.Type)
		}
		return
	}
}

// scan inspects body bytes (decompressed, if they were compressed).
func (in *Inspector) scan(p []byte) {
	if in.sniffInflated {
		in.sniffJSON(p, &in.sniffInflated) // as a decompressing server hands it on
		if in.err != nil {
			return
		}
	}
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
	in.stopValues()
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
	info.SQLi, info.XSS = slices.Clone(in.found.SQLi), slices.Clone(in.found.XSS)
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
	in.buf, in.line, in.name, in.cd, in.ctype = nil, nil, nil, nil, nil
	in.values, in.val, in.keys = false, nil, nil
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
	if in.values && in.kind != xmlKind {
		in.found.Name(name)
	}
	if len(in.info.Fields) < maxNames {
		kept := name
		if len(kept) > maxKeptName {
			// PHP drops leading spaces: padding them in must not cut off the name.
			kept = strings.TrimLeft(kept, " ")
		}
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
				in.valueBytes(p)
				return
			}
			in.valueBytes(p[:i])
			in.endValue()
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
	in.valName = name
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
			// b starts with the byte before any boundary it holds: the LF
			// the body is read after, the LF that ended the headers, or
			// what was kept below.
			j := bytes.Index(b, in.delim)
			if j < 0 {
				// Keep what could be a boundary, and the two bytes before it.
				if keep := len(in.delim) + 1; len(b) > keep {
					in.content(b[:len(b)-keep])
					b = b[len(b)-keep:]
				}
				in.buf = append(in.buf[:0], b...)
				return
			}
			// PHP cuts a line at 5120 bytes and reads the preamble and some
			// parts line by line, Werkzeug takes a CR or nothing before a
			// boundary in places: one only after an LF is read alike.
			if j == 0 || b[j-1] != '\n' {
				in.fail("multipart_boundary", "multipart boundary in the middle of a line")
				break
			}
			// Right after the headers of a named part: PHP reads its content
			// up to the next "\n--boundary", Go and the rest take this one.
			// No client sends a part without the line break before it.
			if j == 1 && in.lead && in.cd != nil {
				in.fail("multipart_boundary", "multipart boundary right after a part's headers")
				break
			}
			// A part opened with CRLF ends at CRLF for Go and busboy: before an
			// LF alone they read on, PHP and the rest stop. The part's own
			// lines are read strictly; the empty line after its headers had
			// its CR checked there.
			if in.crlf && !in.after && !(j == 1 && in.lead) && (j < 2 || b[j-2] != '\r') {
				in.fail("multipart_boundary", "multipart boundary after a line break unlike its part's")
				break
			}
			in.content(b[:j-1])
			in.endValue()
			b = b[j+len(in.delim):]
			in.newPart()
			in.state = stBoundary
		case stBoundary, stHeaders:
			i := bytes.IndexByte(b, '\n')
			// The line's length first, its bytes then: fed whole or byte by
			// byte, the same limit breaks.
			if i < 0 {
				if in.longLine(len(in.line) + len(b)); in.err == nil {
					in.header(len(b))
				}
				if in.err == nil {
					in.line = append(in.line, b...)
				}
				b = nil
				break
			}
			if in.longLine(len(in.line) + i); in.err == nil {
				in.header(i + 1)
			}
			if in.err != nil {
				break
			}
			line := append(in.line, b[:i]...)
			in.line = line[:0]
			cr := bytes.HasSuffix(line, []byte{'\r'})
			if cr {
				line = line[:len(line)-1]
			}
			if in.state == stBoundary {
				// "--boundary" alone opens a part, "--boundary--" closes the
				// body (and is read as a part too, as PHP reads past it).
				if len(line) > 0 && string(line) != "--" {
					in.fail("multipart_boundary", "multipart line that starts with the boundary and goes on (%s)", short(string(line)))
					break
				}
				in.after, in.crlf = len(line) > 0, cr
				in.state = stHeaders
			} else {
				in.headerLine(line, cr)
				if in.state == stContent {
					// The LF that ended the headers starts the content's
					// first line: a boundary right after it is at a line
					// start.
					b = b[i:]
					in.lead = true
					continue
				}
			}
			b = b[i+1:]
		}
	}
	if in.err == nil {
		in.buf = append(in.buf[:0], b...)
	}
}

// maxHeaderLine is the longest line of a part's headers. PHP reads them
// in a buffer of 5120 bytes and takes a longer line for two: what is
// past the cut would be a header of its own to PHP alone.
const maxHeaderLine = 4 << 10

func (in *Inspector) longLine(n int) {
	if n > maxHeaderLine {
		in.fail("multipart_header", "multipart header line longer than %s", human(maxHeaderLine))
	}
}

// content takes the next bytes of a part's content.
func (in *Inspector) content(b []byte) {
	if in.lead && len(b) > 0 {
		b = b[1:] // the LF that ended the headers is no content
		in.lead = false
	}
	if in.isValue {
		in.valueBytes(b)
		in.formSize += int64(len(b))
		in.checkFormSize()
	}
}

func (in *Inspector) newPart() {
	in.hdrSize, in.hdrLines, in.cd, in.ctype, in.inCD, in.isValue, in.lead = 0, 0, nil, nil, false, false, false
}

// header accounts for n bytes of a part's header block.
func (in *Inspector) header(n int) {
	in.hdrSize += n
	if in.hdrSize > maxPartHeaderSize {
		in.fail("max_part_headers", "multipart part headers larger than %s", human(maxPartHeaderSize))
	}
}

// headerLine handles one header line of a part, as PHP's
// multipart_buffer_headers does; cr is whether a CR ended it.
//
// Before the closing boundary every parser reads the headers, and each
// reads odd lines its own way: Werkzeug ends a line at a lone CR and
// strips white space before the colon, PHP stops at a NUL, takes a line
// without a colon for more of the header before, and sees the empty line
// in "\n\r\n" that Werkzeug does not. Such lines are refused there.
// After it only PHP goes on, and its reading is followed.
func (in *Inspector) headerLine(line []byte, cr bool) {
	// A boundary among the headers: a line start to every parser, which
	// the closing boundary must not hide from the strict reading above.
	if bytes.HasPrefix(line, in.delim) {
		in.fail("multipart_boundary", "multipart boundary among a part's headers")
		return
	}
	strict := !in.after
	if strict {
		switch {
		case cr != in.crlf:
			in.fail("multipart_header", "multipart part whose lines end differently")
		case bytes.IndexByte(line, '\r') >= 0:
			in.fail("multipart_header", "CR inside a multipart header line")
		case bytes.IndexByte(line, 0) >= 0:
			in.fail("multipart_header", "NUL in a multipart header line")
		}
		if in.err != nil {
			return
		}
	}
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
	// previous header for PHP.
	key, value, isHeader := bytes.Cut(line, []byte{':'})
	if strict && (isSpace(line[0]) || !isHeader || len(key) == 0 || !tokenOnly(string(key))) {
		in.fail("multipart_header", "multipart header line that backends read differently (%s)", short(string(line)))
		return
	}
	if isSpace(line[0]) || !isHeader {
		if in.inCD {
			in.cd = append(in.cd, line...)
		}
		return
	}
	in.inCD = false
	trimmed := bytes.TrimLeftFunc(value, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
	// PHP compares the key with strcasecmp, ASCII only: a key that matches
	// only under Unicode folding ("Content-Diſposition", U+017F) is another
	// header to PHP and must not hide the real one.
	switch {
	case asciiFoldEqual(string(key), "content-disposition"):
		if in.cd != nil {
			// PHP takes the first, Werkzeug and others may take the last.
			if strict {
				in.fail("multipart_header", "multipart part with two Content-Disposition headers")
			}
			return
		}
		in.cd = append([]byte{}, trimmed...)
		in.inCD = true
	case asciiFoldEqual(string(key), "content-type"):
		if in.ctype != nil && strict {
			in.fail("multipart_header", "multipart part with two Content-Type headers")
			return
		}
		if in.ctype == nil {
			in.ctype = append([]byte{}, trimmed...)
		}
	}
}

func (in *Inspector) endHeaders() {
	in.state = stContent
	strict := !in.after
	if in.cd == nil {
		// PHP skips the part; Werkzeug refuses a form, others skip it or
		// read it otherwise. Parts of multipart/related have none.
		if strict && in.formData {
			in.fail("multipart_header", "multipart part without Content-Disposition")
		}
		return
	}
	cd := string(in.cd)
	d := disposition(cd)
	if strict && d.odd != "" {
		in.fail("multipart_disposition", "multipart part that backends name differently: %s (%s)", d.odd, short(cd))
		return
	}
	// A file to any of them counts as one: to busboy and Werkzeug also a
	// part with only filename* (PHP: a value), to busboy one of type
	// application/octet-stream. Go and busboy keep an empty filename=""
	// as a value, so its content counts as form data too.
	octet, _, _ := strings.Cut(string(in.ctype), ";")
	file := d.hasFile || d.fileStar || asciiFoldEqual(strings.TrimSpace(octet), "application/octet-stream")
	switch {
	case file:
		in.field(d.name, true)
	case d.hasName:
		in.field(d.name, false)
	}
	in.isValue = d.hasName && !d.hasFile || d.hasFile && d.fileName == ""
	in.valName = d.name
	if in.err != nil || !strict {
		return
	}
	// Go's mime (and Werkzeug) also read RFC 2231 parameters and escapes
	// their own way: a part Go names, or takes for a file, otherwise than
	// PHP is another field to each, so it cannot be inspected. Go skips a
	// part it cannot parse; Werkzeug reads any disposition type.
	if _, p, err := mime.ParseMediaType(cd); err == nil {
		// An empty filename* overrides filename for Go: a value to it.
		if f, ok := p["filename"]; ok && f == "" {
			in.isValue = true
		}
		goName, named := p["name"]
		_, goFile := p["filename"]
		if named && (!d.hasName || goName != d.name || goFile != (d.hasFile || d.fileStar)) {
			in.fail("multipart_disposition", "multipart part that backends name differently (%s)", short(cd))
		}
	}
}

// asciiFoldEqual reports whether s equals the lower-case ASCII word,
// folding only A-Z as C's strcasecmp does.
func asciiFoldEqual(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// disp is a Content-Disposition value as disposition reads it.
type disp struct {
	name     string
	hasName  bool
	hasFile  bool   // filename, as PHP reads it
	fileName string // its value
	fileStar bool   // filename* (RFC 2231), which PHP does not read
	odd      string // why backends would name the part differently
}

// disposition reads the name and filename parameters of a
// Content-Disposition value like PHP: quotes with backslash escapes, the
// last occurrence of a parameter wins, keys compared without case (ASCII
// only, as strcasecmp). It notes what others read otherwise: name* in
// any charset (Werkzeug), a parameter given twice (busboy takes the
// first), a key with white space in it. What is odd is read as PHP does
// all the same: after the closing boundary nothing is refused for it, and
// the name must still count.
func disposition(cd string) disp {
	var d disp
	note := func(why string) {
		if d.odd == "" {
			d.odd = why
		}
	}
	names, files := 0, 0
	for cd != "" {
		var pair string
		pair, cd = getword(cd, ';')
		cd = strings.TrimLeftFunc(cd, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
		if !strings.Contains(pair, "=") {
			continue
		}
		key, value := getword(pair, '=')
		k := strings.ToLower(asciiOnly(key))
		// PHP honours quotes in a parameter's name too: what they hold is
		// more of the name to PHP, more parameters to Werkzeug. A quote can
		// hide only a ; or a =, neither of which a token holds.
		if !tokenOnly(key) {
			note("a parameter name that is no token")
		}
		if quotesApart(value) {
			note("quotes the parsers end apart")
		}
		// Werkzeug wants the value right after the =: name= "x" is no
		// parameter to it, and a file is a value.
		if value != "" && isSpace(value[0]) {
			note("white space after a parameter's =")
		}
		// PHP quotes with ', Werkzeug and Go do not: a ; or a parameter
		// inside is another to them. An RFC 2231 value (utf-8''a.txt)
		// holds two, and nothing PHP would read as more.
		if strings.Contains(k, "*") && strings.ContainsAny(value, ";\"") || !strings.Contains(k, "*") && singleQuote(pair) {
			note("a single quote outside double quotes")
		}
		switch {
		case asciiFoldEqual(key, "name"):
			d.name, d.hasName = getwordConf(value), true
			names++
			d.unquotedOdd(value)
		case asciiFoldEqual(key, "filename"):
			d.hasFile, d.fileName = true, getwordConf(value)
			files++
			d.unquotedOdd(value)
		case strings.HasPrefix(k, "name*"):
			d.odd = "name* (RFC 2231)"
		case strings.HasPrefix(k, "filename*"):
			d.fileStar = true
		}
	}
	switch {
	case d.odd != "":
	case names > 1:
		d.odd = "name given twice"
	case files > 1:
		d.odd = "filename given twice"
	}
	return d
}

// unquotedOdd notes an unquoted value that Werkzeug would cut short: it
// ends one at the first byte that is no token character (/, =, @, {, a
// space), PHP only at white space, Go errs or reads on.
func (d *disp) unquotedOdd(value string) {
	v := strings.TrimFunc(value, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
	if v == "" || v[0] == '"' || d.odd != "" {
		return
	}
	for i := 0; i < len(v); i++ {
		if !tchar(v[i]) {
			d.odd = "an unquoted value with " + strconv.QuoteRune(rune(v[i]))
			return
		}
	}
}

// singleQuote reports a ' outside a double-quoted string (with backslash
// escapes).
func singleQuote(cd string) bool {
	in := false
	for i := 0; i < len(cd); i++ {
		switch c := cd[i]; {
		case in && c == '\\':
			i++
		case c == '"':
			in = !in
		case !in && c == '\'':
			return true
		}
	}
	return false
}

// asciiOnly is s with every byte past ASCII made '?', so that lowering it
// folds A-Z alone, as strcasecmp does.
func asciiOnly(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 0x80 {
			b[i] = '?'
		}
	}
	return string(b)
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

// quotesApart reports whether a parameter's value holds a double quote
// that PHP and the rest read apart. PHP's getword opens a quoted run at a
// quote anywhere and lets a backslash escape only a quote; Werkzeug, Go
// and busboy read a quoted string only at the value's start and let a
// backslash escape any byte (\\" ends one for them, not for PHP). A ; in
// such a run is another parameter to one and not to the other, also where
// PHP's run never closes and takes the rest of the header.
func quotesApart(v string) bool {
	v = strings.TrimLeftFunc(v, func(r rune) bool { return r < 0x80 && isSpace(byte(r)) })
	if !strings.HasPrefix(v, `"`) {
		return strings.Contains(v, `"`)
	}
	php, rfc := -1, -1
	for i := 1; i < len(v); i++ {
		if v[i] == '\\' {
			i++
		} else if v[i] == '"' {
			rfc = i
			break
		}
	}
	for i := 1; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) && v[i+1] == '"' {
			i++
		} else if v[i] == '"' {
			php = i
			break
		}
	}
	return rfc < 0 || php != rfc || strings.Contains(v[rfc+1:], `"`)
}

// tokenOnly reports whether s holds only bytes of an HTTP token.
func tokenOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if !tchar(s[i]) {
			return false
		}
	}
	return true
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// mediaType is the media type of ct as typeOf reads it.
func mediaType(ct string) string {
	mt := strings.ToLower(trimSpaceLeft(ct))
	if i := strings.IndexFunc(mt, func(r rune) bool { return r >= utf8.RuneSelf || r != '/' && !tchar(byte(r)) }); i >= 0 {
		mt = mt[:i]
	}
	return mt
}

// typeOf classifies a Content-Type the way the most lenient backend picks
// a body parser: PHP's media type ends at the first ';', ',' or space;
// parsers that trim whitespace (Go's mime, Node, Python) read
// "application/xml\t;x", "\xa0application/xml" or "application/xml "
// as XML. So whitespace of any kind goes in front, the type is lowercased
// as Go's mime does (U+0130 is i), and it ends at the first byte that is
// no token character nor '/'. Inspecting what PHP would not parse is
// stricter for PHP and what keeps the others safe.
func typeOf(ct string) string {
	switch mt := mediaType(ct); {
	case mt == "application/x-www-form-urlencoded":
		return "form"
	case strings.HasPrefix(mt, "multipart/"):
		return "multipart" // Spring, Tomcat and Python parse multipart/mixed as a form too
	case strings.Contains(mt, "json"):
		return "json"
	case mt == "text/xml" || mt == "application/xml" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+xml"):
		return "xml" // not image/svg+xml: uploaded drawings often carry a DOCTYPE
	case strings.HasPrefix(mt, "text/"):
		if laravelJSON(ct) {
			return "json"
		}
		return "text"
	}
	if laravelJSON(ct) {
		return "json"
	}
	return "other"
}

// laravelJSON reports whether Laravel reads a body of this Content-Type as
// JSON: it looks for "/json" or "+json" anywhere in the header
// (Request::isJson), parameters included.
func laravelJSON(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "/json") || strings.Contains(ct, "+json")
}

// trimSpaceLeft takes off what any parser may take for space in front:
// ASCII whitespace, the Latin-1 bytes NEL (0x85) and NBSP (0xa0) as Node
// and Python read a header, and Unicode's spaces.
func trimSpaceLeft(s string) string {
	for s != "" {
		if c := s[0]; isSpace(c) || c == 0x85 || c == 0xa0 {
			s = s[1:]
			continue
		}
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError || !unicode.IsSpace(r) {
			return s
		}
		s = s[n:]
	}
	return s
}

// trimSpaceRight is trimSpaceLeft at the end.
func trimSpaceRight(s string) string {
	for s != "" {
		if c := s[len(s)-1]; isSpace(c) || c == 0x85 || c == 0xa0 {
			s = s[:len(s)-1]
			continue
		}
		r, n := utf8.DecodeLastRuneInString(s)
		if r == utf8.RuneError || !unicode.IsSpace(r) {
			return s
		}
		s = s[:len(s)-n]
	}
	return s
}

// tchar reports whether c may stand in an HTTP token (RFC 9110).
func tchar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// MediaType is a Content-Type's kind as the inspector reads it: form,
// multipart, json, xml, text or other (typeOf).
func MediaType(ct string) string { return typeOf(ct) }

// Boundary is a multipart Content-Type's boundary as backends read it:
// PHP's way (boundary). two says backends may read another, so the body
// would be other parts to each and cannot be inspected (b is then PHP's):
//   - the parameters name a boundary more than once (boundaryParams),
//     where Tomcat, Django and Werkzeug take the last;
//   - PHP finds none, or another, where others read the parameter
//     ("BOUNDARY=B; x=boundary; x=y": PHP looks for the lowercase word
//     first, then takes the value after the next '=', y);
//   - the standard way (Go's mime, as busboy reads it) finds another
//     ("xboundary=A; boundary=B");
//   - PHP keeps a space at either end that others trim ("boundary=B ;x",
//     NBSP or NEL, which Python strips).
func Boundary(ct string) (b string, ok, two bool) {
	_, params, err := mime.ParseMediaType(ct)
	std := params["boundary"]
	n, star, named := boundaryParams(ct)
	// Werkzeug reads an unquoted value only as far as a token goes: Xy Z
	// is Xy to it, Xy Z to PHP.
	php, quoted, phpOK := boundary(ct)
	switch {
	case !phpOK && n == 0 && std == "":
		return "", false, false
	case !phpOK, n > 1,
		n == 1 && named != php,
		err == nil && std != "" && std != php,
		trimSpaceLeft(php) != php || trimSpaceRight(php) != php,
		php == "", star,
		!bcharsOnly(php), !quoted && !tokenOnly(php):
		return php, false, true
	}
	return php, true, false
}

// bcharsOnly reports whether b holds only RFC 2046's boundary characters.
// Every client's boundary does; Werkzeug decodes %22 in a quoted one to a
// quote, and a boundary that is another to it hides every part.
func bcharsOnly(b string) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("'()+_,-./:=? ", c) >= 0) {
			return false
		}
	}
	return true
}

// boundaryParams counts the parameters of ct named boundary or boundary*
// (RFC 2231), cut at every ';' and ',' as the least careful parser cuts
// them: names without case, spaces of any kind around them. value is the
// last one's, its spaces and quotes taken off (a quoted value holding ';'
// or ',' comes out cut, and so unlike PHP's: refused, not misread).
func boundaryParams(ct string) (n int, star bool, value string) {
	for i, p := range strings.FieldsFunc(ct, func(r rune) bool { return r == ';' || r == ',' }) {
		if i == 0 {
			continue // the media type
		}
		name, v, _ := strings.Cut(p, "=")
		name = lowerASCII(trimSpaceRight(trimSpaceLeft(name)))
		if name == "boundary" || strings.HasPrefix(name, "boundary*") {
			n++
			// RFC 2231: Werkzeug and Go decode it, PHP reads it raw.
			star = star || name != "boundary"
			value = trimSpaceRight(trimSpaceLeft(v))
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
		}
	}
	return n, star, value
}

// boundary extracts the multipart boundary like PHP's rfc1867 parser: the
// first "boundary" (case-sensitive, else without case), then '=' and the
// value, quoted or up to ',' or ';'.
func boundary(ct string) (b string, quoted, ok bool) {
	i := strings.Index(ct, "boundary")
	if i < 0 {
		i = strings.Index(lowerASCII(ct), "boundary")
	}
	if i < 0 {
		return "", false, false
	}
	if _, b, ok = strings.Cut(ct[i:], "="); !ok {
		return "", false, false
	}
	if strings.HasPrefix(b, `"`) {
		end := strings.IndexByte(b[1:], '"')
		if end < 0 {
			return "", false, false
		}
		return b[1 : 1+end], true, true
	}
	if end := strings.IndexAny(b, ",;"); end >= 0 {
		b = b[:end]
	}
	return b, false, true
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
