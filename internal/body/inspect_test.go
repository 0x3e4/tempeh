package body

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"gopkg.in/yaml.v3"
)

// utf16le and utf16be encode s as UTF-16, as Jackson reads it.
func utf16le(s string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

func utf16be(s string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u))
	}
	return string(b)
}

func limits(t *testing.T, mod func(*Limits)) *Limits {
	t.Helper()
	l := DefaultLimits()
	l.MaxDepth, l.MaxPartHeaders, l.MaxFields, l.MaxFiles = 4, 4, 10, 3
	if mod != nil {
		mod(&l)
	}
	if err := l.Prepare(); err != nil {
		t.Fatal(err)
	}
	return &l
}

// inspect runs a body through an inspector, in one piece and byte by
// byte: both must agree.
func inspect(t *testing.T, ctype, body string, l *Limits) (*Inspector, *Violation) {
	t.Helper()
	h := http.Header{"Content-Type": {ctype}}
	whole := NewInspector(h, int64(len(body)), l)
	whole.Write([]byte(body))
	whole.Close()
	bytewise := NewInspector(h, int64(len(body)), l)
	for i := 0; i < len(body); i++ {
		bytewise.Write([]byte{body[i]})
	}
	bytewise.Close()
	a, b := whole.Info(), bytewise.Info()
	if (whole.Err() == nil) != (bytewise.Err() == nil) || whole.Err() == nil && (!slices.Equal(a.Fields, b.Fields) || a.FieldCount != b.FieldCount || a.Files != b.Files || a.Depth != b.Depth ||
		a.PartHeaders != b.PartHeaders || whole.formSize != bytewise.formSize) {
		t.Fatalf("byte by byte differs:\n whole %+v %v\n bytes %+v %v", a, whole.Err(), b, bytewise.Err())
	}
	if whole.Err() != nil && whole.Err().Limit != bytewise.Err().Limit {
		t.Fatalf("byte by byte: %v, whole: %v", bytewise.Err(), whole.Err())
	}
	return whole, whole.Err()
}

func mp(parts ...string) string {
	return "preamble\r\n--XyZ\r\n" + strings.Join(parts, "\r\n--XyZ\r\n") + "\r\n--XyZ--\r\n"
}

const mpType = "multipart/form-data; boundary=XyZ"

func TestForm(t *testing.T) {
	in, v := inspect(t, "application/x-www-form-urlencoded", "a=1&b[c][d]=2&&=x&%61%5B%5D=3&a=4&flag", limits(t, nil))
	if v != nil {
		t.Fatal(v)
	}
	info := in.Info()
	if !slices.Equal(info.Fields, []string{"a", "b[c][d]", "a[]", "flag"}) || info.FieldCount != 5 || info.Depth != 2 || !info.Complete {
		t.Fatalf("%+v", info)
	}

	for _, c := range []struct{ body, limit string }{
		{"a[b][c][d][e][f]=1", "max_depth"},
		{"a%5Bb%5D%5Bc%5D%5Bd%5D%5Be%5D%5Bf%5D=1", "max_depth"},
		{"x=1&php_session_upload_progress=1", "deny_fields"},
		{strings.Repeat("a=1&", 11), "max_fields"},
		{strings.Repeat("n", 5000) + "=1", "field_name"},
	} {
		if _, v := inspect(t, "Application/X-WWW-Form-Urlencoded; charset=UTF-8", c.body, limits(t, nil)); v == nil || v.Limit != c.limit {
			t.Errorf("%.40q: got %v, want %s", c.body, v, c.limit)
		}
	}
	_, v = inspect(t, "application/x-www-form-urlencoded", "a="+strings.Repeat("x", 100), limits(t, func(l *Limits) { l.MaxFormSize = 64 }))
	if v == nil || v.Limit != "max_form_size" {
		t.Fatal(v)
	}
}

func TestMultipart(t *testing.T) {
	body := mp(
		"Content-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\nworld",
		"Content-Disposition: form-data; name=\"doc[a][b]\"; filename=\"x;y.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n-XyZ is no boundary",
		"Content-Disposition: form-data; name=\"empty\"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n",
	)
	in, v := inspect(t, mpType, body, limits(t, nil))
	if v != nil {
		t.Fatal(v)
	}
	info := in.Info()
	if !slices.Equal(info.Fields, []string{"title", "doc[a][b]", "empty"}) || info.Files != 2 || info.Depth != 2 || info.PartHeaders != 2 {
		t.Fatalf("%+v", info)
	}

	// LF line endings, a quoted boundary in an upper-case Content-Type.
	lf := "--a b\nContent-Disposition: form-data; name=one\n\n1\n--a b\nContent-Disposition: form-data; name=two\n\n2\n--a b--\n"
	in, v = inspect(t, `MULTIPART/FORM-DATA; BOUNDARY="a b"`, lf, limits(t, nil))
	if v != nil || !slices.Equal(in.Info().Fields, []string{"one", "two"}) {
		t.Fatalf("%v %+v", v, in.Info())
	}

	deny := limits(t, nil)
	for name, part := range map[string]string{
		"plain":        `Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"`,
		"single quote": `content-disposition: form-data; NAME='PHP_SESSION_UPLOAD_PROGRESS'`,
		"unquoted":     `Content-Disposition:form-data;name=PHP_SESSION_UPLOAD_PROGRESS extra`,
		"last wins":    `Content-Disposition: form-data; name="a"; name="PHP_SESSION_UPLOAD_PROGRESS"`,
		"quoted ;":     `Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"; x="a\";name=y"`,
		"folded":       "Content-Disposition: form-data;\r\n name=\"PHP_SESSION_UPLOAD_PROGRESS\"",
		"no colon":     "Content-Disposition: form-data;\r\nname=\"PHP_SESSION_UPLOAD_PROGRESS\"",
	} {
		if _, v := inspect(t, mpType, mp(part+"\r\n\r\nkey"), deny); v == nil || !strings.Contains("deny_fields multipart_disposition multipart_header", v.Limit) {
			t.Errorf("%s: got %v", name, v)
		}
	}
	// Two Content-Disposition headers: PHP takes the first, others the last.
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=a\r\nContent-Disposition: form-data; name=b\r\n\r\nx"), deny); v == nil || v.Limit != "multipart_header" {
		t.Errorf("second Content-Disposition: %v", v)
	}

	headers := "Content-Disposition: form-data; name=a\r\n" + strings.Repeat("X-Pad: 1\r\n", 4)
	big := "Content-Disposition: form-data; name=a" + strings.Repeat("\r\nX-Pad: "+strings.Repeat("p", 3<<10), 6)
	files := ""
	for i := range 4 {
		files += "Content-Disposition: form-data; name=\"f[]\"; filename=\"\"\r\n\r\n"
		if i < 3 {
			files += "\r\n--XyZ\r\n"
		}
	}
	for _, c := range []struct{ name, body, limit string }{
		{"part headers", mp(headers + "\r\nv"), "max_part_headers"},
		{"header bytes", mp(big + "\r\n\r\nv"), "max_part_headers"},
		{"boundary line", "--XyZ" + strings.Repeat(" ", 20<<10) + "\r\n", "multipart_header"},
		{"header line", mp("Content-Disposition: form-data; name=a\r\nX-Pad: " + strings.Repeat("p", 5<<10) + "\r\n\r\nv"), "multipart_header"},
		{"depth", mp("Content-Disposition: form-data; name=\"a[1][2][3][4][5]\"\r\n\r\nv"), "max_depth"},
		{"empty files", mp(files), "max_files"},
		{"after the last boundary", mp("Content-Disposition: form-data; name=a\r\n\r\nv") +
			"Content-Disposition: form-data; name=PHP_SESSION_UPLOAD_PROGRESS\r\n\r\nv", "deny_fields"},
	} {
		if _, v := inspect(t, mpType, c.body, limits(t, nil)); v == nil || v.Limit != c.limit {
			t.Errorf("%s: got %v, want %s", c.name, v, c.limit)
		}
	}

	small := limits(t, func(l *Limits) { l.MaxFormSize = 100 })
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=f; filename=a\r\n\r\n"+strings.Repeat("x", 1000)), small); v != nil {
		t.Errorf("file contents count as form data: %v", v)
	}
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=f\r\n\r\n"+strings.Repeat("x", 1000)), small); v == nil || v.Limit != "max_form_size" {
		t.Errorf("form value: %v", v)
	}
	// The value and the CR before the boundary: 100 bytes, the LF that
	// ended the headers is no part of it.
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=f\r\n\r\n"+strings.Repeat("x", 99)), small); v != nil {
		t.Errorf("form value of 100 bytes: %v", v)
	}
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=f\r\n\r\n"+strings.Repeat("x", 100)), small); v == nil || v.Limit != "max_form_size" {
		t.Errorf("form value of 101 bytes: %v", v)
	}
}

// A boundary right after the empty line that ends a part's headers opens
// the next part: PHP reads boundaries line by line, so a part must not hide
// behind one whose headers are empty or that a malformed line opened.
func TestMultipartBoundaryAfterHeaders(t *testing.T) {
	const deny = "Content-Disposition: form-data; name=PHP_SESSION_UPLOAD_PROGRESS\r\n\r\nx\r\n"
	file := "--XyZ\r\nContent-Disposition: form-data; name=\"f[]\"; filename=\"a\"\r\n\r\nx\r\n"
	for _, c := range []struct{ name, body, limit string }{
		{"empty headers", "--XyZ\r\n\r\n--XyZ\r\n" + deny + "--XyZ--\r\n", "deny_fields"},
		{"empty headers, LF", "--XyZ\n\n--XyZ\nContent-Disposition: form-data; name=PHP_SESSION_UPLOAD_PROGRESS\n\nx\n--XyZ--\n", "deny_fields"},
		{"after a value", "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n--XyZ\r\n" + deny + "--XyZ--\r\n", "multipart_boundary"},
		{"hidden files", strings.Repeat("--XyZ\r\n\r\n"+file, 4) + "--XyZ--\r\n", "max_files"},
		{"malformed line", "--XyZjunk\r\n\r\n--XyZ\r\n" + deny + "--XyZ--\r\n", "multipart_boundary"},
		{"inside content", "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nv\r\n--XyZnot-a-boundary\r\n--XyZ--\r\n", "multipart_boundary"},
		{"white space after", "--XyZ \r\nContent-Disposition: form-data; name=a\r\n\r\nv\r\n--XyZ--\r\n", "multipart_boundary"},
		{"after the closing one", "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nv\r\n--XyZ--x\r\n", "multipart_boundary"},
	} {
		// multipart/mixed needs no Content-Disposition: the hidden part
		// itself breaks the limit. A form without one is refused first.
		if _, v := inspect(t, "multipart/mixed; boundary=XyZ", c.body, limits(t, nil)); v == nil || v.Limit != c.limit {
			t.Errorf("%s: got %v, want %s", c.name, v, c.limit)
		}
		if _, v := inspect(t, mpType, c.body, limits(t, nil)); v == nil {
			t.Errorf("%s: a form passed", c.name)
		}
	}
	// What browsers send still passes.
	in, v := inspect(t, mpType, "--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n\r\n--XyZ\r\nContent-Disposition: form-data; name=b\r\n\r\n2\r\n--XyZ--\r\n", limits(t, nil))
	if v != nil || !slices.Equal(in.Info().Fields, []string{"a", "b"}) {
		t.Fatalf("%v %+v", v, in.Info())
	}
}

// A part that PHP, Go, busboy or Werkzeug name or count differently is
// refused or counted as the most do; one all read alike passes.
func TestMultipartDisposition(t *testing.T) {
	deny := limits(t, func(l *Limits) { l.DenyFields = append(l.DenyFields, "role") })
	for name, cd := range map[string]string{
		"name*":                `form-data; name*=utf-8''__proto__`,
		"name* continued":      `form-data; name*0="__pro"; name*1="to__"`,
		"name* encoded":        `form-data; name*=UTF-8''%5F%5Fproto%5F%5F`,
		"name and name*":       `form-data; name="ok"; name*=utf-8''role`,
		"same name*":           `form-data; name="a"; name*=utf-8''a`,
		"name* latin-1":        `form-data; name="ok"; name*=iso-8859-1''role`,
		"name* ascii":          `form-data; name="ok"; name*=ascii''role`,
		"name* only latin-1":   `form-data; name*=iso-8859-1''role`,
		"attachment, name*":    `attachment; name="ok"; name*=utf-8''role`,
		"name* and junk":       `form-data; name="ok"; name*=utf-8''role; junk`,
		"name* and a file":     `form-data; name*=utf-8''f; filename="a.txt"`,
		"name twice":           `form-data; name="role"; name="ok"`,
		"filename twice":       `form-data; name="f"; filename="a"; filename=""`,
		"space in a key":       `form-data; name ="ok"`,
		"space, Go errs":       `form-data; name="ok"; name ="role"`,
		"attachment, quotes":   `attachment; name='ok'`,
		"single quotes":        `form-data; name='ok'`,
		"unparsable for Go":    `form-data; name=a b`,
		"unquoted /":           `form-data; name=role/x`,
		"unquoted =":           `form-data; name=role=x`,
		"unquoted @":           `form-data; name=role@x`,
		"unquoted {":           `form-data; name=role{x`,
		"quote hides name":     `form-data; name=ok; x='a; name="role"'`,
		"quote hides file":     `form-data; name=ok; x='a; filename="r.txt"'`,
		"attachment, escape":   `attachment; name="a\/b"`,
		"quote in a key":       `form-data; name=ok; x"a;name=role;b"=1`,
		"quote in a key*":      `form-data; name=ok; x*'a;name=role;y'=1`,
		"key quote hides file": `form-data; name=ok; x"a;filename=r.txt;b"=1`,
		"quote in name*":       `form-data; name=ok; filename*=utf-8'a; name="role"'`,
		"quote in a value":     `form-data; name=ok; x=a"b;name=role;c"d`,
		"value quote, file":    `form-data; name=ok; x=a"b;filename=r.txt;c"d`,
		"backslashes":          `form-data; name=ok; x="a\\"; name=role; y="b"`,
		"backslashes, file":    `form-data; name=ok; x="a\\"; filename=r.txt; y="b"; z`,
		"backslashes, name":    `form-data; name="ok\\"; name=role; y="b"`,
		"backslashes, open":    `form-data; name=ok; x="a\\"; name=role`,
		"after the quote":      `form-data; name=ok; x="a"b"c;name=role;d"`,
		"unclosed":             `form-data; name="ok; filename=r.txt`,
		"space after =":        `form-data; name="f"; filename= "a.txt"`,
		"tab after =":          "form-data; name=\"f\"; filename=\ta.txt",
		"space before a name":  `form-data; name= "role"`,
	} {
		if _, v := inspect(t, mpType, mp("Content-Disposition: "+cd+"\r\n\r\nv"), deny); v == nil || v.Limit != "multipart_disposition" {
			t.Errorf("%s: got %v, want multipart_disposition", name, v)
		}
	}
	for name, cd := range map[string]string{
		"plain":           `form-data; name="a"`,
		"empty file":      `form-data; name="f"; filename=""`,
		"filename and *":  `form-data; name="f"; filename="a.txt"; filename*=utf-8''%C3%A4.txt`,
		"filename* only":  `form-data; name="file"; filename*=utf-8''%C3%A4.txt`,
		"UTF-8 name":      "form-data; name=\"gr\xc3\xb6\xc3\x9fe\"",
		"quote in a name": `form-data; name="f"; filename="O'Brien.txt"`,
		"unquoted":        `form-data; name=field_1.x`,
		"attachment":      `attachment; name="a"`,
		"Go escapes":      `form-data; name="a\"b"; filename="O'Brien \\ x.txt"`,
	} {
		if _, v := inspect(t, mpType, mp("Content-Disposition: "+cd+"\r\n\r\nv"), deny); v != nil {
			t.Errorf("%s: %v", name, v)
		}
	}
	// deny_fields still names the field on PHP's reading.
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=role\r\n\r\nv"), deny); v == nil || v.Limit != "deny_fields" {
		t.Errorf("PHP's name: %v", v)
	}

	// Files as any of them counts one: filename* (busboy, Werkzeug),
	// application/octet-stream without a filename (busboy).
	files := limits(t, func(l *Limits) { l.MaxFiles = 1 })
	for name, part := range map[string]string{
		"filename*": "Content-Disposition: form-data; name=\"f\"; filename*=utf-8''a.txt\r\n\r\nv",
		"octet":     "Content-Disposition: form-data; name=\"f\"\r\nContent-Type: Application/Octet-Stream; x=y\r\n\r\nv",
	} {
		in, v := inspect(t, mpType, mp(part, part), files)
		if v == nil || v.Limit != "max_files" {
			t.Errorf("%s: %v %+v", name, v, in.Info())
		}
	}
	// Go and busboy keep filename="" as a value: its content is form data.
	small := limits(t, func(l *Limits) { l.MaxFormSize = 100 })
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=f; filename=\"\"\r\n\r\n"+strings.Repeat("x", 2000)), small); v == nil || v.Limit != "max_form_size" {
		t.Errorf("empty filename: %v", v)
	}
	// An empty filename* overrides filename for Go: a value again.
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=\"f\"; filename=\"a\"; filename*=utf-8''\r\n\r\n"+strings.Repeat("x", 2000)), small); v == nil || v.Limit != "max_form_size" {
		t.Errorf("empty filename*: %v", v)
	}
}

// PHP matches the Content-Disposition key with strcasecmp, ASCII only: a
// key that folds to it only in Unicode is another header and must not
// hide the real one, which PHP reads.
func TestMultipartUnicodeKey(t *testing.T) {
	deny := limits(t, nil)
	for _, decoy := range []string{"Content-Di\u017fposition", "Content-Di\u017fpo\u017fition"} {
		headers := decoy + ": form-data; name=a\r\nContent-Disposition: form-data; name=PHP_SESSION_UPLOAD_PROGRESS\r\n\r\nx"
		// Before the close such a key is refused, after it PHP's reading
		// is followed.
		if _, v := inspect(t, mpType, mp(headers), deny); v == nil || v.Limit != "multipart_header" {
			t.Errorf("%q: got %v, want multipart_header", decoy, v)
		}
		body := "--XyZ\r\nContent-Disposition: form-data; name=ok\r\n\r\nv\r\n--XyZ--\r\n" + headers
		if _, v := inspect(t, mpType, body, deny); v == nil || v.Limit != "deny_fields" {
			t.Errorf("%q after the close: got %v, want deny_fields", decoy, v)
		}
	}
	if d := disposition("form-data; name=a; f\u0130lename=x"); !d.hasName || d.hasFile || d.fileStar || d.odd == "" { // refused, never a file
		t.Errorf("f\u0130lename read as filename: %+v", d)
	}
	if !asciiFoldEqual("CONTENT-disposition", "content-disposition") || asciiFoldEqual("content-di\u017fposition", "content-disposition") {
		t.Error("asciiFoldEqual")
	}
}

// What the review of the fix found the parsers read apart: PHP cuts a
// line at 5120 bytes, Werkzeug reads a lone CR as a line end and strips
// a key. Each body hides a part named role from one of them; each is
// refused.
func TestMultipartParsersApart(t *testing.T) {
	deny := limits(t, func(l *Limits) { l.DenyFields = append(l.DenyFields, "role") })
	role := "--XyZ\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n"
	long := strings.Repeat("a", 5120)
	part := func(headers string) string { return "--XyZ\r\n" + headers + "\r\n\r\n" + long + role }
	for name, body := range map[string]string{
		"long preamble":    long + role,
		"long empty file":  part(`Content-Disposition: form-data; name="f"; filename=""`),
		"long, no CD":      part("X-Foo: bar"),
		"long, skipped":    part(`Content-Disposition: form-data; name="a]b"; filename="x.txt"`),
		"long header":      "--XyZ\r\nX-Pad: " + strings.Repeat("a", 5113) + "Content-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n",
		"CR boundary":      "--XyZ\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nv\r" + role,
		"preamble midline": "junk" + role,
		"CR preamble":      "pre\r" + role,
		"lone CR header":   "--XyZ\r\nX-Foo: a\rContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n",
		"lone CR in CD":    "--XyZ\r\nContent-Disposition: form-data; name=\"role\"\r; name=\"ok\"\r\n\r\nx\r\n--XyZ--\r\n",
		"decoy lone CR":    "--XyZ\r\nX: a\rContent-Disposition: form-data; name=\"role\"\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nx\r\n--XyZ--\r\n",
		"NUL blank":        "--XyZ\r\nX: y\r\n\x00\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n",
		"LF CRLF blank":    "--XyZ\r\nX: y\n\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n",
		"key space":        "--XyZ\r\nContent-Disposition : form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n",
		"decoy key space":  "--XyZ\r\nContent-Disposition : form-data; name=\"role\"\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nx\r\n--XyZ--\r\n",
		"colonless":        "--XyZ\r\nContent-Disposition: form-data; name=\"role\"\r\n; name=\"ok\"\r\n\r\nx\r\n--XyZ--\r\n",
		"folded":           "--XyZ\r\nContent-Disposition: form-data;\r\n name=\"ok\"\r\n\r\nx\r\n--XyZ--\r\n",
		"no CD":            "--XyZ\r\nX-Foo: bar\r\n\r\nx\r\n--XyZ--\r\n",
	} {
		if _, v := inspect(t, mpType, body, deny); v == nil {
			t.Errorf("%s: got %v", name, v)
		}
	}
	// Each refused by its own rule: with a Content-Disposition that PHP
	// reads, and a part that would only be read leniently after a false
	// closing boundary.
	ok := "Content-Disposition: form-data; name=\"ok\""
	for name, c := range map[string]struct{ body, limit string }{
		"midline close":       {"--XyZ\r\n" + ok + "\r\n\r\nx--XyZ--\r\n\r\n--XyZ\r\nContent-Disposition : form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n", "multipart_boundary"},
		"long preamble":       {long + role, "multipart_boundary"},
		"CR boundary":         {"--XyZ\r\n" + ok + "\r\n\r\nv\r" + role, "multipart_boundary"},
		"LF CRLF, named":      {"--XyZ\r\n" + ok + "\n\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n", "multipart_header"},
		"NUL, named":          {"--XyZ\r\n" + ok + "\r\n\x00\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n", "multipart_header"},
		"LF close, CRLF":      {"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\n--XyZ--\r\n" + ok + "\r\n--XyZ\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n", "multipart_boundary"},
		"LF first, close":     {"--XyZ\nContent-Disposition: form-data; name=\"a\"\n\nv\n--XyZ--\n" + ok + "\n--XyZ\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n", "multipart_boundary"},
		"close after headers": {"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--XyZ--\r\n" + ok + "\r\n--XyZ\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nx\r\n--XyZ--\r\n", "multipart_boundary"},
		"key VT":              {"--XyZ\r\nContent-Disposition\x0b: form-data; name=\"role\"\r\n" + ok + "\r\n\r\nx\r\n--XyZ--\r\n", "multipart_header"},
		"key FS":              {"--XyZ\r\n\x1cContent-Disposition: form-data; name=\"role\"\r\n" + ok + "\r\n\r\nx\r\n--XyZ--\r\n", "multipart_header"},
		"key NBSP":            {"--XyZ\r\nContent-Disposition\u00a0: form-data; name=\"role\"\r\n" + ok + "\r\n\r\nx\r\n--XyZ--\r\n", "multipart_header"},
		"LF close, value":     {"--XyZ\r\n" + ok + "\r\n\r\nv\n--XyZ--\r\n\r\n" + strings.Repeat("z", 3000) + "\r\n--XyZ--\r\n", "multipart_boundary"},
		"two Content-Types":   {"--XyZ\r\n" + ok + "\r\nContent-Type: text/plain\r\nContent-Type: application/octet-stream\r\n\r\nx\r\n--XyZ--\r\n", "multipart_header"},
	} {
		if _, v := inspect(t, mpType, c.body, deny); v == nil || v.Limit != c.limit {
			t.Errorf("%s: got %v, want %s", name, v, c.limit)
		}
	}
	// After the closing boundary only PHP reads on, as it does: lenient,
	// but what it finds still counts.
	for name, c := range map[string]struct{ epilogue, limit string }{
		"empty line":      {"\r\n", ""},
		"text":            {"the end\r\n", ""},
		"a hidden part":   {"Content-Disposition: form-data; name=\"role\"\r\n\r\nx", "deny_fields"},
		"space after =":   {"Content-Disposition: form-data; name= \"role\"\r\n\r\nx", "deny_fields"},
		"single quotes":   {"Content-Disposition: form-data; name='role'\r\n\r\nx", "deny_fields"},
		"odd before it":   {"Content-Disposition: form-data; x\"y\"=1; name=role\r\n\r\nx", "deny_fields"},
		"quote before it": {"Content-Disposition: form-data; x=a\"b\"; name=role\r\n\r\nx", "deny_fields"},
	} {
		body := "--XyZ\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nv\r\n--XyZ--\r\n" + c.epilogue
		got := ""
		if _, v := inspect(t, mpType, body, deny); v != nil {
			got = v.Limit
		}
		if got != c.limit {
			t.Errorf("%s: got %q, want %q", name, got, c.limit)
		}
	}
	// LF alone throughout, as some clients send, passes.
	lf := "--XyZ\nContent-Disposition: form-data; name=\"a\"\nContent-Type: text/plain\n\nv\n--XyZ--\n"
	if _, v := inspect(t, mpType, lf, deny); v != nil {
		t.Errorf("LF: %v", v)
	}
}

// Fed in random pieces, a body is read as fed whole.
func TestMultipartPieces(t *testing.T) {
	frags := []string{"\r\n", "\n", "\r", "--XyZ", "--XyZ--", "\x00", "a", "Content-Disposition: form-data; name=\"f\"",
		"; filename=\"x\"", "Content-Type: text/plain", "\r\n\r\n", "\n\n", "x: y"}
	rng := rand.New(rand.NewPCG(1, 2))
	l := limits(t, func(l *Limits) { l.MaxFormSize = 1 << 20 })
	h := http.Header{"Content-Type": {mpType}}
	for range 20000 {
		var sb strings.Builder
		for range rng.IntN(12) {
			sb.WriteString(frags[rng.IntN(len(frags))])
		}
		body := sb.String()
		whole := NewInspector(h, int64(len(body)), l)
		whole.Write([]byte(body))
		pieces := NewInspector(h, int64(len(body)), l)
		for rest := body; rest != ""; {
			n := 1 + rng.IntN(len(rest))
			pieces.Write([]byte(rest[:n]))
			rest = rest[n:]
		}
		a, b := whole.Info(), pieces.Info()
		ea, eb := whole.Err(), pieces.Err()
		if (ea == nil) != (eb == nil) || ea != nil && ea.Limit != eb.Limit ||
			ea == nil && (a.FieldCount != b.FieldCount || a.Files != b.Files || whole.formSize != pieces.formSize) {
			t.Fatalf("%q:\n whole  %+v %v %d\n pieces %+v %v %d", body, a, ea, whole.formSize, b, eb, pieces.formSize)
		}
	}
}

func TestJSON(t *testing.T) {
	in, v := inspect(t, "application/json; charset=utf-8",
		`{"user":{"name":"a\"b","tags":["x",{"k":1}]},"list":[[1,2],[3]],"s":"{[not structure]}","e":"\\"}`, limits(t, nil))
	if v != nil {
		t.Fatal(v)
	}
	info := in.Info()
	if !slices.Equal(info.Fields, []string{"user", "name", "tags", "k", "list", "s", "e"}) || info.Depth != 4 || !info.Complete {
		t.Fatalf("%+v", info)
	}
	for _, c := range []struct{ name, body, limit string }{
		{"proto", `{"a":{"__proto__":{"admin":true}}}`, "deny_fields"},
		{"escaped proto", `[{"__proto__":{}}]`, "deny_fields"},
		// UTF-16 and UTF-32 are refused: a code unit with a 0x22 byte
		// (U+0122 is 22 01 in UTF-16LE) would end a string early here and
		// hide the keys after it from deny_fields and max_nesting.
		{"utf-16 proto", "{\x00\"\x00_\x00_\x00p\x00r\x00o\x00t\x00o\x00_\x00_\x00\"\x00:\x001\x00}\x00", "json_encoding"},
		{"utf-16 hidden proto", utf16le(`{"a":"` + "Ģ" + `","__proto__":{"isAdmin":true}}`), "json_encoding"},
		{"utf-16be hidden nesting", utf16be(`{"a":"` + "∀" + `","b":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`), "json_encoding"},
		{"nesting", strings.Repeat("[", 200) + strings.Repeat("]", 200), "max_nesting"},
		{"long key", `{"` + strings.Repeat("k", 5000) + `":1}`, "field_name"},
	} {
		if _, v := inspect(t, "application/vnd.api+json", c.body, limits(t, nil)); v == nil || v.Limit != c.limit {
			t.Errorf("%s: got %v, want %s", c.name, v, c.limit)
		}
	}
	// A value is not a key, and many keys are fine.
	if _, v := inspect(t, "application/json", `{"a":"__proto__","b":[`+strings.Repeat(`{"x":1},`, 20000)+`{}]}`, limits(t, nil)); v != nil {
		t.Errorf("%v", v)
	}
}

func TestXML(t *testing.T) {
	doc := `<?xml version="1.0"?><soap:Envelope xmlns:soap="x"><!-- <evil> --><soap:Body a="/>" b='>'>` +
		`<m><![CDATA[<not><an><element>]]></m><br/><x /></soap:Body></soap:Envelope>`
	in, v := inspect(t, "application/soap+xml", doc, limits(t, nil))
	if v != nil {
		t.Fatal(v)
	}
	if info := in.Info(); info.Depth != 3 || !slices.Equal(info.Fields, []string{"soap:Envelope", "soap:Body", "m", "br", "x"}) {
		t.Fatalf("%+v", info)
	}
	xxe := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`
	for _, c := range []struct{ name, body, limit string }{
		{"xxe", xxe, "xml_dtd"},
		{"lowercase", `<!doctype r><r/>`, "xml_dtd"},
		{"nesting", strings.Repeat("<a>", 200), "max_nesting"},
		{"utf-16", "\xff\xfe<\x00r\x00/\x00>\x00", "xml_encoding"},
	} {
		if _, v := inspect(t, "text/xml", c.body, limits(t, nil)); v == nil || v.Limit != c.limit {
			t.Errorf("%s: got %v, want %s", c.name, v, c.limit)
		}
	}
	allow := limits(t, func(l *Limits) { l.AllowXMLDTD = true })
	if in, v := inspect(t, "application/xml", xxe+`<!-- ]> -->`, allow); v != nil || in.Info().Depth != 1 {
		t.Errorf("allowed DTD: %v %+v", v, in.Info())
	}
	if _, v := inspect(t, "image/svg+xml", `<!DOCTYPE svg><svg/>`, limits(t, nil)); v != nil {
		t.Errorf("svg upload: %v", v)
	}
}

func TestCompressed(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write([]byte(s))
		w.Close()
		return b.Bytes()
	}
	run := func(ctype, enc string, body []byte, l *Limits) *Inspector {
		in := NewInspector(http.Header{"Content-Type": {ctype}, "Content-Encoding": {enc}}, int64(len(body)), l)
		for i := 0; i < len(body); i += 7 {
			in.Write(body[i:min(i+7, len(body))])
		}
		in.Close()
		return in
	}
	if in := run("application/json", "gzip", gz(`{"a":{"__proto__":1}}`), limits(t, nil)); in.Err() == nil || in.Err().Limit != "deny_fields" {
		t.Errorf("gzip JSON: %v", in.Err())
	}
	if in := run("application/x-www-form-urlencoded", "gzip", gz("a=1&b=2"), limits(t, nil)); in.Err() != nil || in.Info().FieldCount != 2 || !in.Info().Complete {
		t.Errorf("gzip form: %v %+v", in.Err(), in.Info())
	}
	// Laravel behind a server that decompresses reads JSON as it does
	// uncompressed; a body that only claims gzip is read as sent.
	for _, ct := range []string{"application/x-www-form-urlencoded; a=/json", `multipart/related; type="application/json"`} {
		if in := run(ct, "gzip", gz(` {"_method":"DELETE"}`), limits(t, nil)); in.Err() == nil || in.Err().Limit != "content_type" {
			t.Errorf("%q gzip JSON: %v", ct, in.Err())
		}
		if in := run(ct, "gzip", []byte(`{"_method":"DELETE"}`), limits(t, nil)); in.Err() == nil || in.Err().Limit != "content_type" {
			t.Errorf("%q JSON that claims gzip: %v", ct, in.Err())
		}
	}
	if in := run("application/x-www-form-urlencoded; a=/json", "gzip", gz("a=1"), limits(t, nil)); in.Err() != nil || in.Info().FieldCount != 1 {
		t.Errorf("gzip form naming JSON: %v %+v", in.Err(), in.Info())
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write([]byte(`<!DOCTYPE x><x/>`))
	zw.Close()
	if in := run("application/xml", "deflate", z.Bytes(), limits(t, nil)); in.Err() == nil || in.Err().Limit != "xml_dtd" {
		t.Errorf("deflate XML: %v", in.Err())
	}
	// A bomb is refused once it has grown 100 times its size, long before
	// the 64 MiB that bound any body.
	bomb := gz(`{"a":"` + strings.Repeat("0", 70<<20) + `"}`)
	if in := run("application/json", "gzip", bomb, limits(t, nil)); in.Err() == nil || in.Err().Limit != "compression" {
		t.Errorf("decompression bomb (%d bytes): %v", len(bomb), in.Err())
	}
	// A large body that compresses as JSON does is inspected whole.
	var big strings.Builder
	big.WriteString(`{"rows":[`)
	for i := range 60000 {
		fmt.Fprintf(&big, `{"id":%d,"v":"%x"},`, i, uint32(i*2654435761))
	}
	big.WriteString(`{}]}`)
	if in := run("application/json", "gzip", gz(big.String()), limits(t, nil)); in.Err() != nil || !in.Info().Complete {
		t.Errorf("%d bytes of JSON: %v", big.Len(), in.Err())
	}
	// What tempeh cannot decompress, it has not inspected: refused, not
	// waved through to an upstream that may read it anyway.
	if in := run("application/json", "gzip", gz(`{"a":1}`)[:10], limits(t, nil)); in.Err() == nil || in.Err().Limit != "encoding" || in.Info().Complete {
		t.Errorf("truncated: %v %+v", in.Err(), in.Info())
	}
	var raw bytes.Buffer // deflate without the zlib header, as ASP.NET Core reads it
	fw, _ := flate.NewWriter(&raw, flate.DefaultCompression)
	fw.Write([]byte(`{"a":{"__proto__":1}}`))
	fw.Close()
	if in := run("application/json", "deflate", raw.Bytes(), limits(t, nil)); in.Err() == nil || in.Err().Limit != "encoding" {
		t.Errorf("raw deflate: %v", in.Err())
	}
	corrupt := gz(`{"a":"` + strings.Repeat("x", 5000) + `"}`)
	corrupt[len(corrupt)/2] ^= 0xff
	if in := run("application/json", "gzip", corrupt, limits(t, nil)); in.Err() == nil || in.Err().Limit != "encoding" {
		t.Errorf("corrupt gzip: %v", in.Err())
	}
	if in := run("application/json", "gzip", []byte("not gzip at all"), limits(t, nil)); in.Err() == nil || in.Err().Limit != "encoding" {
		t.Errorf("not gzip: %v", in.Err())
	}
	if v := NewInspector(http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"br"}}, -1, limits(t, nil)).Err(); v == nil || v.Limit != "encoding" {
		t.Errorf("brotli: %v", v)
	}
	// A request that ends early still stops the goroutine, and the stream
	// it cut short is not the client's fault.
	in := NewInspector(http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, -1, limits(t, nil))
	in.Write(gz(`{"a":1}`)[:15])
	in.Release()
	if v := in.Err(); v != nil {
		t.Errorf("released early: %v", v)
	}
}

func TestInspectorModes(t *testing.T) {
	in := NewInspector(http.Header{"Content-Type": {"application/json"}}, -1, limits(t, func(l *Limits) { l.MaxSize = 10 }))
	if err := in.Write([]byte(`{"a":"0123456789"}`)); err == nil || in.Err().Limit != "max_size" || in.Info().Type != "json" {
		t.Fatalf("max_size: %v %+v", err, in.Info())
	}
	off := NewInspector(http.Header{"Content-Type": {mpType}}, -1, limits(t, func(l *Limits) { l.Mode = Off }))
	if off.Write([]byte(mp(strings.Repeat("A: b\r\n", 50)))) != nil || off.Info().Type != "multipart" {
		t.Fatal("mode off still inspects")
	}
}

func TestLimitsConfig(t *testing.T) {
	l := DefaultLimits()
	err := yaml.Unmarshal([]byte(`
max_size: 8M
hosts:
  files.example.com: {max_size: 1G, deny_fields: []}
  "*.example.com": {mode: shadow}
`), &l)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Prepare(); err != nil {
		t.Fatal(err)
	}
	if l.MaxSize != 8<<20 || l.For("www.example.org").MaxSize != 8<<20 {
		t.Fatal("base")
	}
	f := l.For("Files.Example.com:443")
	if f.MaxSize != 1<<30 || f.Mode != Enforce || len(f.deny) != 0 || f.MaxFields != 5000 {
		t.Fatalf("files: %+v", f)
	}
	if s := l.For("a.b.example.com"); s.Mode != Shadow || s.MaxSize != 8<<20 || !s.deny["php_session_upload_progress"] {
		t.Fatalf("wildcard: %+v", s)
	}
	if l.For("example.com").Mode != Enforce {
		t.Fatal("*.example.com matched example.com")
	}

	bad := DefaultLimits()
	if err := yaml.Unmarshal([]byte("hosts: {a.example.com: {max_sise: 1}}"), &bad); err != nil {
		t.Fatal(err)
	}
	if err := bad.Prepare(); err == nil || !strings.Contains(err.Error(), "max_sise") {
		t.Fatalf("typo in a host override: %v", err)
	}

	for in, want := range map[string]Size{"65536": 65536, "512k": 512 << 10, "16 MiB": 16 << 20, "1G": 1 << 30, "2kb": 2048} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "M", "-1", "1T", "1.5M"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) accepted", in)
		}
	}
}

// A tab before the parameters (or before the type) does not hide the body
// from inspection: parsers that trim HTTP's whitespace read the real type.
func TestTypeWithTab(t *testing.T) {
	for _, c := range []struct{ ctype, body, limit string }{
		{"application/x-www-form-urlencoded\t;charset=utf-8", "x=1&php_session_upload_progress=1", "deny_fields"},
		{"\tapplication/x-www-form-urlencoded", "x=1&php_session_upload_progress=1", "deny_fields"},
		{"multipart/form-data\t; boundary=XyZ", mp("Content-Disposition: form-data; name=\"a[b][c][d][e][f]\"\r\n\r\nx"), "max_depth"},
		{"application/xml\t;charset=utf-8", `<!DOCTYPE r><r/>`, "xml_dtd"},
		{"text/xml\t", `<!DOCTYPE r><r/>`, "xml_dtd"},
	} {
		if _, v := inspect(t, c.ctype, c.body, limits(t, nil)); v == nil || v.Limit != c.limit {
			t.Errorf("%q: got %v, want %s", c.ctype, v, c.limit)
		}
	}
}

// Whitespace any backend trims, before the type or after it, does not
// hide the body either; a type it does not end stays another.
func TestTypeWithSpaces(t *testing.T) {
	for ct, want := range map[string]string{
		"\xa0application/xml":                        "xml",
		"application/xml\xa0;charset=utf-8":          "xml",
		"application/x-www-form-urlencoded\x85":      "form",
		"application/xml\u2003":                      "xml",
		"\u2003Application/XML\t;x":                  "xml",
		"appl\u0130cation/xml":                       "xml", // lowercased as Go's mime does
		"application/xmlx":                           "other",
		"application/x-www-form-urlencoded:x":        "form",
		"multipart/form-data\u00a0; boundary=XyZ":    "multipart",
		"text/plain\xa0":                             "text",
		"application/vnd.api+json\x85; charset=utf8": "json",
	} {
		if got := typeOf(ct); got != want {
			t.Errorf("%q: %s, want %s", ct, got, want)
		}
	}
	if _, v := inspect(t, "application/x-www-form-urlencoded\xa0;x", "x=1&php_session_upload_progress=1", limits(t, nil)); v == nil || v.Limit != "deny_fields" {
		t.Errorf("NBSP before the parameters: %v", v)
	}
}

// A boundary backends read differently refuses the body: each would see
// other parts. Where only one finds a boundary, it counts.
func TestMultipartTwoBoundaries(t *testing.T) {
	body := mp("Content-Disposition: form-data; name=\"a[b][c][d][e][f]\"\r\n\r\nx")
	for _, ct := range []string{"multipart/form-data; boundary=XyZ ;x", "multipart/form-data; boundary=XyZ ;charset=utf-8", "multipart/form-data; xboundary=A; boundary=XyZ",
		"multipart/form-data; boundary*=utf-8''XyZ", "multipart/form-data; boundary = XyZ",
		"multipart/form-data; boundary=A; boundary=XyZ", "multipart/form-data; boundary=XyZ; BOUNDARY=A", "multipart/form-data; boundary=A, boundary=XyZ",
		"multipart/form-data; BOUNDARY=XyZ; x=boundary", "multipart/form-data; Boundary=XyZ; foo=\"boundary\"",
		"multipart/form-data; boundary=XyZ\xa0", "multipart/form-data; boundary=XyZ\x85;x=y", "multipart/form-data; boundary=\u2003XyZ",
		"multipart/form-data; boundary=\xa0XyZ", "multipart/form-data; BOUNDARY=XyZ; x=boundary; x=y"} {
		if _, v := inspect(t, ct, body, limits(t, nil)); v == nil || v.Limit != "multipart_boundary" {
			t.Errorf("%q: %v, want multipart_boundary", ct, v)
		}
	}
	for _, ct := range []string{mpType, `multipart/form-data; boundary="XyZ"`, "multipart/form-data; BOUNDARY=XyZ",
		"multipart/mixed; boundary=XyZ", "Multipart/Related; boundary=XyZ; type=\"application/xop+xml\"", "multipart/form-data; charset=utf-8; boundary=XyZ",
		"multipart/form-data; xboundary=XyZ"} { // the last: PHP's alone, which tempeh reads
		if _, v := inspect(t, ct, body, limits(t, nil)); v == nil || v.Limit != "max_depth" {
			t.Errorf("%q: %v, want max_depth", ct, v)
		}
	}
}

// A browser's boundary holds the word, as a value: one boundary still.
func TestBoundaryWord(t *testing.T) {
	for ct, want := range map[string]string{
		"multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW":   "----WebKitFormBoundary7MA4YWxkTrZu0gW",
		"multipart/form-data; boundary=\"boundary\"":                            "boundary",
		"multipart/form-data;boundary=---------------------------9051914041544": "---------------------------9051914041544",
	} {
		if b, ok, two := Boundary(ct); !ok || two || b != want {
			t.Errorf("%q: %q %v %v", ct, b, ok, two)
		}
	}
	if b, ok, two := Boundary("multipart/form-data"); ok || two || b != "" {
		t.Errorf("none: %q %v %v", b, ok, two)
	}
	// Clients' boundaries hold only RFC 2046's characters; Werkzeug reads
	// %22 in a quoted one as a quote, and so another boundary.
	for _, ct := range []string{
		"multipart/form-data; boundary=----geckoformboundary1a2b3c",
		"multipart/form-data; boundary=\"a'()+_-./:=? b\"",
		"multipart/form-data; boundary=Boundary_1_123456_1700000000000",
	} {
		if _, ok, two := Boundary(ct); !ok || two {
			t.Errorf("%q refused", ct)
		}
	}
	for _, ct := range []string{
		`multipart/form-data; boundary="Xy%22Z"`,
		`multipart/form-data; boundary=Xy%Z`,
		`multipart/form-data; boundary="Xy\"Z"`,
		`multipart/form-data; boundary=Xy*Z`,
		"multipart/form-data; boundary=Xy\x7fZ",
		// Unquoted, Werkzeug reads only a token: Xy.
		"multipart/form-data; boundary=Xy Z",
		"multipart/form-data; boundary=Xy:Z",
		"multipart/form-data; boundary=Xy/Z",
		"multipart/form-data; boundary=Xy=Z",
		"multipart/form-data; boundary=Xy(Z)",
		"multipart/form-data; boundary=Xy?Z",
		// RFC 2231: XyZ to Werkzeug, utf-8''XyZ to PHP.
		"multipart/form-data; boundary*=utf-8''XyZ; junk",
		"multipart/form-data; boundary*=utf-8''XyZ",
		"multipart/form-data; boundary=",
		`multipart/form-data; boundary=""`,
	} {
		if _, ok, two := Boundary(ct); ok || !two {
			t.Errorf("%q passed", ct)
		}
	}
}

// Laravel reads a body as JSON when "/json" or "+json" stands anywhere in
// its Content-Type: a text or other type is inspected as JSON; a form,
// upload or XML that also names JSON is refused, as PHP and the others
// read the body as that.
func TestLaravelJSON(t *testing.T) {
	for ct, want := range map[string]string{
		"text/plain; a=/json":           "json",
		"application/octet-stream+json": "json",
		"application/x-foo; x=+JSON":    "json",
		"text/plain":                    "text",
		"application/x-foo":             "other",
	} {
		if got := MediaType(ct); got != want {
			t.Errorf("%q: %s, want %s", ct, got, want)
		}
	}
	in, v := inspect(t, "text/plain; a=/json", `{"__proto__":1}`, limits(t, nil))
	if v == nil || v.Limit != "deny_fields" {
		t.Errorf("JSON in text: %v %+v", v, in.Info())
	}
	for _, ct := range []string{"application/x-www-form-urlencoded; a=/json", mpType + "; a=/json", "application/xml; x=+json"} {
		for _, body := range []string{`{"_method":"DELETE"}`, "\r\n\t [{}]"} {
			if _, v := inspect(t, ct, body, limits(t, nil)); v == nil || v.Limit != "content_type" {
				t.Errorf("%q %q: %v, want content_type", ct, body, v)
			}
		}
	}
	if in, v := inspect(t, "application/x-www-form-urlencoded; a=/json", " _method=DELETE", limits(t, nil)); v != nil || !slices.Equal(in.Info().Fields, []string{" _method"}) {
		t.Errorf("form that is no JSON: %v %q", v, in.Info().Fields)
	}
	if _, v := inspect(t, "application/xml; x=+json", "<a>{}</a>", limits(t, nil)); v != nil {
		t.Errorf("XML that is no JSON: %v", v)
	}
	// RFC 2387 names the root part's type: an upload like any other.
	related := `multipart/related; type="application/json"; boundary=XyZ`
	body := mp("Content-Disposition: form-data; name=\"__proto__\"\r\n\r\n{\"a\":1}")
	if in, v := inspect(t, related, body, limits(t, nil)); v == nil || v.Limit != "deny_fields" {
		t.Errorf("multipart/related: %v %+v", v, in.Info())
	}
	if _, v := inspect(t, related, mp("Content-Type: application/json\r\n\r\n{\"a\":1}"), limits(t, nil)); v != nil {
		t.Errorf("multipart/related: %v", v)
	}
}

// PHP drops a name's leading spaces: however many, the name is kept for
// the rules.
func TestFieldLeadingSpaces(t *testing.T) {
	in, v := inspect(t, "application/x-www-form-urlencoded", strings.Repeat("+", 300)+"_method=DELETE", limits(t, nil))
	if v != nil || len(in.Info().Fields) != 1 || in.Info().Fields[0] != "_method" {
		t.Errorf("%v %q", v, in.Info().Fields)
	}
}
