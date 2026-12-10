package body

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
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
		a.PartHeaders != b.PartHeaders) {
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
		"Content-Disposition: form-data; name=\"doc[a][b]\"; filename=\"x;y.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n--XyZnot-a-boundary? it is, for PHP",
		"Content-Disposition: form-data; name=\"empty\"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n",
	)
	in, v := inspect(t, mpType, body, limits(t, nil))
	if v != nil {
		t.Fatal(v)
	}
	info := in.Info()
	if !slices.Equal(info.Fields, []string{"title", "doc[a][b]", "empty"}) || info.Files != 2 || info.Depth != 2 || info.PartHeaders != 3 {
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
		if _, v := inspect(t, mpType, mp(part+"\r\n\r\nkey"), deny); v == nil || v.Limit != "deny_fields" {
			t.Errorf("%s: got %v", name, v)
		}
	}
	// Only the first Content-Disposition counts, as in PHP.
	if _, v := inspect(t, mpType, mp("Content-Disposition: form-data; name=a\r\nContent-Disposition: form-data; name=PHP_SESSION_UPLOAD_PROGRESS\r\n\r\nx"), deny); v != nil {
		t.Errorf("second Content-Disposition: %v", v)
	}

	headers := "Content-Disposition: form-data; name=a\r\n" + strings.Repeat("X-Pad: 1\r\n", 4)
	big := "Content-Disposition: form-data; name=a\r\nX-Pad: " + strings.Repeat("p", 20<<10)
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
		{"boundary line", "--XyZ" + strings.Repeat(" ", 20<<10) + "\r\n", "max_part_headers"},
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
