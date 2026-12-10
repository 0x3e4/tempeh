package body

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"slices"
	"testing"
)

var fuzzTypes = []string{
	"application/x-www-form-urlencoded",
	mpType,
	"application/json",
	"application/xml",
	"text/plain",
	// Content-Types that also name JSON, as Laravel reads them
	"application/x-www-form-urlencoded; a=/json",
	`multipart/related; type="application/json"`,
	mpType + "; a=/json",
	"application/xml; a=+json",
}

// FuzzInspector streams arbitrary bodies of every type the inspector
// parses. Whatever the body:
//   - the verdict and what was seen do not depend on how the body was cut
//     into writes (the inspect helper compares one write with byte by byte),
//     or a client could hide a field by splitting its packets;
//   - the same body gzip-compressed gives the same verdict and fields, or
//     compression would hide what the upstream decompresses and parses;
//   - what is kept for rules and the log stays within its bounds.
func FuzzInspector(f *testing.F) {
	f.Add(uint8(0), []byte("a=1&b[c][d]=2&__proto__=x"))
	f.Add(uint8(1), []byte(mp("Content-Disposition: form-data; name=\"a\"\r\n\r\nv",
		"Content-Disposition: form-data; name=\"f\"; filename=\"x\"\r\nContent-Type: text/plain\r\n\r\nbody")))
	f.Add(uint8(1), []byte("--XyZ\nContent-Disposition: form-data; name=PHP_SESSION_UPLOAD_PROGRESS\n\nx\n--XyZ--"))
	f.Add(uint8(2), []byte(`{"a":[1,{"b":"\"}"}],"__proto__":{}}`))
	f.Add(uint8(3), []byte(`<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a><b c="d">&x;</b><!-- --></a>`))
	f.Add(uint8(4), []byte("just text"))
	f.Add(uint8(5), []byte(" {\"_method\":\"DELETE\"}"))
	f.Add(uint8(6), []byte("\r\n[1]"))
	f.Add(uint8(7), []byte("--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\n{\r\n--XyZ--"))
	f.Add(uint8(8), []byte("<a>{}</a>"))
	f.Fuzz(func(t *testing.T, kind uint8, body []byte) {
		if len(body) > 8<<10 {
			return // byte by byte is quadratic in places; the bugs are in short bodies
		}
		ctype := fuzzTypes[int(kind)%len(fuzzTypes)]
		l := limits(t, nil)
		plain, verr := inspect(t, ctype, string(body), l)

		info := plain.Info()
		if len(info.Fields) > maxNames {
			t.Fatalf("%d field names kept", len(info.Fields))
		}
		for _, n := range info.Fields {
			if len(n) > maxKeptName {
				t.Fatalf("field name of %d bytes kept", len(n))
			}
		}

		var zbody bytes.Buffer
		zw := gzip.NewWriter(&zbody)
		zw.Write(body)
		zw.Close()
		h := http.Header{"Content-Type": {ctype}, "Content-Encoding": {"gzip"}}
		z := NewInspector(h, int64(zbody.Len()), l)
		z.Write(zbody.Bytes())
		z.Close()
		zerr, zinfo := z.Err(), z.Info()
		switch {
		case (verr == nil) != (zerr == nil):
			t.Fatalf("plain: %v, gzip: %v", verr, zerr)
		case verr != nil && verr.Limit != zerr.Limit:
			t.Fatalf("plain: %v, gzip: %v", verr, zerr)
		case verr == nil && (!slices.Equal(info.Fields, zinfo.Fields) || info.FieldCount != zinfo.FieldCount ||
			info.Files != zinfo.Files || info.Depth != zinfo.Depth):
			t.Fatalf("plain %+v, gzip %+v", info, zinfo)
		}
	})
}
