package body

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

const sqlAttack = `1' OR 1=1--`

// checked runs body through an inspector that looks at its values: in one
// piece, byte by byte and compressed, which must find the same.
func checked(t *testing.T, ctype, body string) engine.BodyInfo {
	t.Helper()
	run := func(h http.Header, data []byte, step int) *Inspector {
		in := NewInspector(h, int64(len(data)), limits(t, func(l *Limits) { l.MaxFields = 0 }))
		in.CheckValues()
		for len(data) > 0 {
			n := min(step, len(data))
			in.Write(data[:n])
			data = data[n:]
		}
		in.Close()
		return in
	}
	h := http.Header{"Content-Type": {ctype}}
	whole := run(h, []byte(body), len(body)+1)
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(body))
	zw.Close()
	a := whole.Info()
	for name, in := range map[string]*Inspector{
		"byte by byte":    run(h, []byte(body), 1),
		"seven at a time": run(h, []byte(body), 7),
		"compressed":      run(http.Header{"Content-Type": {ctype}, "Content-Encoding": {"gzip"}}, z.Bytes(), 5),
	} {
		b := in.Info()
		if (whole.Err() == nil) != (in.Err() == nil) || whole.Err() == nil && (!slices.Equal(a.SQLi, b.SQLi) || !slices.Equal(a.XSS, b.XSS)) {
			t.Fatalf("%s: %q %q %v, whole: %q %q %v", name, b.SQLi, b.XSS, in.Err(), a.SQLi, a.XSS, whole.Err())
		}
	}
	return a
}

func TestValues(t *testing.T) {
	for _, c := range []struct {
		name, ctype, body string
		sqli, xss         []string
	}{
		{"form", "application/x-www-form-urlencoded", "a=1&id=1%27+OR+1%3D1--&b=2", []string{"id"}, nil},
		{"form, the last value", "application/x-www-form-urlencoded", "a=1&id=1'+OR+1=1--", []string{"id"}, nil},
		{"form, encoded twice", "application/x-www-form-urlencoded", "id=1%2527%2520OR%25201%253D1--", []string{"id"}, nil},
		{"form, no name", "application/x-www-form-urlencoded", "=1'+OR+1=1--", []string{"(unnamed)"}, nil},
		{"form, a name", "application/x-www-form-urlencoded", "1'+OR+1%3D1--=x", []string{sqlAttack}, nil},
		{"form, a password", "application/x-www-form-urlencoded", "user[password]=1'+OR+1=1--", nil, nil},
		{"form, script", "application/x-www-form-urlencoded", "c=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil, []string{"c"}},
		{"upload", mpType, mp("Content-Disposition: form-data; name=\"id\"\r\n\r\n"+sqlAttack,
			"Content-Disposition: form-data; name=\"c\"\r\n\r\n<img src=x\r\nonerror=alert(1)>"), []string{"id"}, []string{"c"}},
		{"upload, a short attack", mpType, mp("Content-Disposition: form-data; name=\"id\"\r\n\r\nadmin'--"), []string{"id"}, nil},
		{"upload, a file", mpType, mp("Content-Disposition: form-data; name=\"f\"; filename=\"a.sql\"\r\n\r\n" + sqlAttack), nil, nil},
		{"upload, an empty file name", mpType, mp("Content-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n" + sqlAttack), []string{"f"}, nil},
		{"upload, a value after a file", mpType, mp("Content-Disposition: form-data; name=\"f\"; filename=\"a.sql\"\r\n\r\nx",
			"Content-Disposition: form-data; name=\"id\"\r\n\r\n"+sqlAttack), []string{"id"}, nil},
		{"upload without its end", mpType, "--XyZ\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n" + sqlAttack, []string{"id"}, nil},
		{"upload, a password", mpType, mp("Content-Disposition: form-data; name=\"pwd\"\r\n\r\n" + sqlAttack), nil, nil},
		{"json", "application/json", `{"a":"x","id":"1' OR 1=1--","n":1}`, []string{"id"}, nil},
		{"json, escaped", "application/json", `{"id":"1\u0027 OR\n1=1--","c":"\u003cscript>alert(\"1\")\u003c\/script>"}`, []string{"id"}, []string{"c"}},
		{"json, lists", "application/json", `{"tags":["a",["1' OR 1=1--"]],"b":{"c":1},"d":["<script>alert(1)</script>"]}`, []string{"tags"}, []string{"d"}},
		{"json, after an object", "application/json", `{"list":[{"x":"y"},"1' OR 1=1--"]}`, []string{"list"}, nil},
		{"json, after a nested object", "application/json", `{"a":{"b":{"c":"d"},"e":"1' OR 1=1--"}}`, []string{"e"}, nil},
		{"json, a string alone", "application/json", `"1' OR 1=1--"`, []string{"(unnamed)"}, nil},
		{"json, a key", "application/json", `{"1' OR 1=1--":1}`, []string{sqlAttack}, nil},
		{"json, a password", "application/json", `{"newPassword":"1' OR 1=1--","password":["1' OR 1=1--"]}`, nil, nil},
		{"json, under a password", "application/json", `{"password":{"value":"1' OR 1=1--","old":["1' OR 1=1--"]},"id":"1' OR 1=1--"}`, []string{"id"}, nil},
		{"json, a raw line break", "application/json", "{\"id\":\"1' OR\n1=1--\"}", []string{"id"}, nil},
		{"json, cut off", "application/json", `{"id":"1' OR 1=1--`, []string{"id"}, nil},
		{"xml", "application/xml", `<a><b>1' OR 1=1--</b></a>`, nil, nil},
		{"xml, a name", "application/xml", `<'or(1)=(1)--><b/>`, nil, nil},
		{"text", "text/plain", sqlAttack, nil, nil},
	} {
		if got := checked(t, c.ctype, c.body); !slices.Equal(got.SQLi, c.sqli) || !slices.Equal(got.XSS, c.xss) {
			t.Errorf("%s: sqli %q, xss %q", c.name, got.SQLi, got.XSS)
		}
	}
}

// Unasked, no value is looked at; after StopValues, none that comes later,
// and what was found stays.
func TestValuesWindow(t *testing.T) {
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	in := NewInspector(h, -1, limits(t, nil))
	in.Write([]byte("id=1'+OR+1=1--"))
	in.Close()
	if i := in.Info(); i.SQLi != nil {
		t.Errorf("looked at unasked: %q", i.SQLi)
	}

	in = NewInspector(h, -1, limits(t, nil))
	in.CheckValues()
	in.Write([]byte("a=1&id=1'+OR+1=1--+and+so"))
	in.StopValues() // in the middle of id
	in.StopValues()
	if i := in.Info(); !slices.Equal(i.SQLi, []string{"id"}) {
		t.Errorf("the value under way: %q", i.SQLi)
	}
	in.Write([]byte("+on&later=1'+OR+1=1--"))
	in.Close()
	if i := in.Info(); !slices.Equal(i.SQLi, []string{"id"}) || i.FieldCount != 3 {
		t.Errorf("after the window: %+v", i)
	}
}

// A compressed body cannot buy more work than an ordinary one, nor a long
// value more memory.
func TestValuesBounded(t *testing.T) {
	in := NewInspector(http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, -1, limits(t, func(l *Limits) { l.MaxFields = 0 }))
	in.CheckValues()
	in.Write([]byte("a=" + strings.Repeat("x", 1<<20)))
	if len(in.val) > engine.MaxRawInput {
		t.Errorf("%d bytes of a value kept", len(in.val))
	}
	in.Write([]byte(strings.Repeat("&b="+strings.Repeat("x ", 2000), 40)))
	if !in.found.Done() {
		t.Error("the budget is not used up")
	}
	in.Write([]byte("&id=1'+OR+1=1--"))
	in.Close()
	if i := in.Info(); i.SQLi != nil {
		t.Errorf("read on past the budget: %q", i.SQLi)
	}
}

// Deeply nested JSON costs no more memory than its text: the keys are kept
// for the first levels only, and still right after the way back.
func TestValuesDeep(t *testing.T) {
	in := NewInspector(http.Header{"Content-Type": {"application/json"}}, -1, limits(t, func(l *Limits) { l.MaxNesting = 0 }))
	in.CheckValues()
	in.Write([]byte(`{"id":` + strings.Repeat("[", 1<<16)))
	if len(in.keys) > maxKeyLevels {
		t.Errorf("%d keys kept", len(in.keys))
	}
	// Back up to the last level whose key is kept, and a value there.
	in.Write([]byte(`{"x":1}` + strings.Repeat("]", 1<<16+1-maxKeyLevels) + `,"1' OR 1=1--"` + strings.Repeat("]", maxKeyLevels-1) + "}"))
	in.Close()
	if i := in.Info(); !slices.Equal(i.SQLi, []string{"id"}) {
		t.Errorf("%q", i.SQLi)
	}
}

// A compressed body cut at the window's end gives the same every time: the
// decompressing goroutine is waited for.
func TestValuesCompressedWindow(t *testing.T) {
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := range 4000 {
		fmt.Fprintf(zw, "f%d=%x&", i, rnd.Uint64())
	}
	zw.Close()
	fields := func(cut int, wait bool) int {
		in := NewInspector(http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Content-Encoding": {"gzip"}}, -1, limits(t, func(l *Limits) { l.MaxFields = 0 }))
		defer in.Release()
		in.CheckValues()
		in.Write(z.Bytes()[:cut])
		if wait {
			time.Sleep(time.Millisecond)
		}
		in.StopValues()
		return in.Info().FieldCount
	}
	for cut := 8 << 10; cut < z.Len(); cut += 37 {
		if n, want := fields(cut, false), fields(cut, true); n != want {
			t.Fatalf("cut at %d: %d fields seen, %d after a wait", cut, n, want)
		}
	}
}

func TestUnescapeJSON(t *testing.T) {
	for in, want := range map[string]string{
		`plain`: "plain", `a\n\t\r\b\f\"\\\/`: "a\n\t\r\b\f\"\\/", `\u0027`: "'", `\ud83d\ude00`: "😀",
		`\ud83d`: "\uFFFD", `\ud83dx`: "\uFFFDx", `\ud83d\u0041`: "\uFFFDA", `\u00`: `\u00`, `\uzzzz`: `\uzzzz`, `\`: `\`, `\x`: "x",
	} {
		if got := unescapeJSON([]byte(in)); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// Whatever the body and however it is cut, the values looked at are the
// same.
func FuzzValues(f *testing.F) {
	f.Add(uint8(0), []byte("a=1&id=1'+OR+1%3D1--&b"))
	f.Add(uint8(1), []byte("--XyZ\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1' OR 1=1--\r\n--XyZ--"))
	f.Add(uint8(1), []byte("--XyZ\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1' OR 1=1--\r\n--Xy"))
	f.Add(uint8(2), []byte(`{"a":[{"b":"x"},"1' OR 1=1--"],"c":"\u0027 OR 1=1--`))
	f.Fuzz(func(t *testing.T, kind uint8, body []byte) {
		if len(body) > 4<<10 {
			return
		}
		checked(t, []string{"application/x-www-form-urlencoded", mpType, "application/json"}[kind%3], string(body))
	})
}
