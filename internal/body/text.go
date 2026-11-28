package body

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
)

// Start is the first max bytes of a body as its upstream reads it, from
// data, what tempeh read of it: decompressed where Content-Encoding says
// gzip or deflate, as servers that decompress request bodies (Express
// does by default) see it. Rules read that start as body.text; a
// compressed body would show them nothing. At most max bytes are
// inflated, so a bomb costs no more than an ordinary body. data that is
// not what the header says, or is cut short, gives what came out of it,
// or data itself where nothing did.
func Start(h http.Header, data []byte, max int) []byte {
	var zr io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))) {
	case "gzip", "x-gzip":
		zr, err = gzip.NewReader(bytes.NewReader(data))
	case "deflate":
		zr, err = zlib.NewReader(bytes.NewReader(data))
	default:
		return trim(data, max)
	}
	if err != nil {
		return trim(data, max)
	}
	out, _ := io.ReadAll(io.LimitReader(zr, int64(max))) // cut short: what came out
	if len(out) == 0 {
		return trim(data, max)
	}
	return out
}

func trim(data []byte, max int) []byte {
	if len(data) > max {
		return data[:max]
	}
	return data
}
