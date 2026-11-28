package body

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"net/http"
	"strings"
	"testing"
)

func TestStart(t *testing.T) {
	plain := "name=xalgotest123&" + strings.Repeat("a", 10000)
	var gz, zl bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte(plain))
	w.Close()
	z := zlib.NewWriter(&zl)
	z.Write([]byte(plain))
	z.Close()
	enc := func(e string) http.Header { return http.Header{"Content-Encoding": {e}} }

	for name, c := range map[string]struct {
		h    http.Header
		data []byte
		want string
	}{
		"plain":        {http.Header{}, []byte(plain), plain[:4096]},
		"gzip":         {enc("gzip"), gz.Bytes(), plain[:4096]},
		"x-gzip":       {enc(" X-Gzip "), gz.Bytes(), plain[:4096]},
		"deflate":      {enc("deflate"), zl.Bytes(), plain[:4096]},
		"cut short":    {enc("gzip"), gz.Bytes()[:40], ""}, // what came out, whatever it is
		"not gzip":     {enc("gzip"), []byte("name=xalgotest123"), "name=xalgotest123"},
		"unknown kind": {enc("br"), []byte("abc"), "abc"},
	} {
		got := string(Start(c.h, c.data, 4096))
		if name == "cut short" {
			if !strings.HasPrefix(plain, got) && got != string(c.data) {
				t.Errorf("%s: %q", name, got)
			}
			continue
		}
		if got != c.want {
			t.Errorf("%s: %.40q (%d bytes), want %.40q", name, got, len(got), c.want)
		}
	}

	// A bomb inflates no further than the start asked for.
	var bomb bytes.Buffer
	w = gzip.NewWriter(&bomb)
	w.Write(make([]byte, 64<<20))
	w.Close()
	if got := Start(enc("gzip"), bomb.Bytes(), 4096); len(got) != 4096 {
		t.Errorf("bomb: %d bytes", len(got))
	}
}
