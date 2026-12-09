package edge

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
)

// gRPC calls (network.grpc, docs "Network"): requests with the
// Content-Type application/grpc. Where network.grpc is on for their host,
// they go to the upstream over HTTP/2 (grpcTransport), their bodies stream
// from the start (readBody), and what tempeh answers itself comes as a
// gRPC status (grpcAnswer). Elsewhere their messages are read for the
// rules as the upstream reads them all the same (grpcText).

// isGRPC reports whether r is a gRPC call: a POST whose Content-Type a
// gRPC server takes as gRPC's (grpcTyped), over any HTTP version. A gRPC
// client speaks HTTP/2, but what decides is what the upstream gets: a
// call over HTTP/1.1 reaches it over HTTP/2 all the same (an https://
// upstream that offers h2, a proxy that bridges), so it must not pass as
// an ordinary request. gRPC-Web (application/grpc-web) is an ordinary
// HTTP request and passes as one.
func isGRPC(r *http.Request) bool {
	return r.Method == http.MethodPost && grpcTyped(r.Header)
}

// grpcTyped reports whether any of a request's Content-Type values is
// gRPC's: a gRPC server takes the call as gRPC on any one of them.
func grpcTyped(h http.Header) bool {
	return slices.ContainsFunc(h.Values("Content-Type"), isGRPCType)
}

// grpcCall reports whether r is a gRPC call to a host network.grpc is on
// for.
func (s *Server) grpcCall(r *http.Request) bool {
	lim := s.limits.Load()
	return lim != nil && lim.networkFor != nil && isGRPC(r) && lim.networkFor(stats.Host(r.Host)).GRPC
}

// grpcAnswer turns an answer to a gRPC call that is not a gRPC one, which
// a gRPC client could only report as an unexpected HTTP status, into a
// gRPC status: tempeh's own (blocked, challenged, rate-limited, the
// upstream unreachable), or an upstream's that is no gRPC answer (an
// error page of a proxy behind tempeh). Status 200 with
// application/grpc, grpc-status and grpc-message in the headers, and no
// body: the Trailers-Only form. A gRPC answer passes as it is.
type grpcAnswer struct {
	http.ResponseWriter
	id      string // the request's, for grpc-message
	wrote   bool   // the final status went out
	swallow bool   // the body is dropped: it was the answer's, not gRPC's
}

func (g *grpcAnswer) WriteHeader(code int) {
	if g.wrote || code < 200 {
		g.ResponseWriter.WriteHeader(code) // a second one is the server's to refuse; 1xx pass
		return
	}
	g.wrote = true
	h := g.Header()
	if isGRPCType(h.Get("Content-Type")) {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	for _, k := range []string{"Content-Length", "Content-Encoding", "Content-Type", "Content-Language",
		"Content-Disposition", "Transfer-Encoding", "Etag", "Last-Modified", "Vary", "Trailer"} {
		h.Del(k)
	}
	h.Set("Content-Type", "application/grpc")
	h.Set("Grpc-Status", strconv.Itoa(grpcStatusOf(code)))
	msg := http.StatusText(code)
	if code == http.StatusOK {
		msg = "the answer is no gRPC answer"
	}
	if msg == "" {
		msg = "HTTP status " + strconv.Itoa(code)
	}
	h.Set("Grpc-Message", grpcMessage(msg+", reference "+g.id))
	g.swallow = true
	g.ResponseWriter.WriteHeader(http.StatusOK)
}

func (g *grpcAnswer) Write(b []byte) (int, error) {
	if !g.wrote {
		g.WriteHeader(http.StatusOK)
	}
	if g.swallow {
		return len(b), nil
	}
	return g.ResponseWriter.Write(b)
}

// Flush passes on: a gRPC answer streams.
func (g *grpcAnswer) Flush() {
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (g *grpcAnswer) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// isGRPCType reports whether a Content-Type is gRPC's as gRPC servers read
// it (grpc-go, grpc-java): application/grpc in any case, alone or followed
// by "+" (a codec: proto, json) or ";" (parameters, whatever they say), and
// spaces, which no server needs but none must get past. Not a strict
// media type: "application/grpc;x" is a gRPC call to grpc-go.
func isGRPCType(ct string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimLeft(ct, " \t")), "application/grpc")
	return ok && (rest == "" || strings.ContainsRune("+; \t", rune(rest[0])))
}

// gRPC status codes (grpc/grpc doc/statuscodes.md).
const (
	grpcUnknown           = 2
	grpcResourceExhausted = 8
	grpcUnimplemented     = 12
	grpcInternal          = 13
	grpcUnavailable       = 14
	grpcPermissionDenied  = 7
	grpcUnauthenticated   = 16
)

// grpcStatusOf maps an HTTP status to a gRPC status as gRPC's own
// clients do (grpc/grpc doc/http-grpc-status-mapping.md), but for 429:
// RESOURCE_EXHAUSTED, which gRPC servers give for a rate limit and a
// client does not retry at once, where UNAVAILABLE would have it try
// again straight away.
func grpcStatusOf(code int) int {
	switch code {
	case http.StatusBadRequest:
		return grpcInternal
	case http.StatusUnauthorized:
		return grpcUnauthenticated
	case http.StatusForbidden:
		return grpcPermissionDenied
	case http.StatusNotFound:
		return grpcUnimplemented
	case http.StatusTooManyRequests:
		return grpcResourceExhausted
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return grpcUnavailable
	}
	return grpcUnknown
}

// grpcMessage percent-encodes a grpc-message value: every byte outside
// printable ASCII, and "%".
func grpcMessage(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < ' ' || c > '~' || c == '%' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// errGRPCRefused ends a gRPC call's body that the rules refused on one of
// its first messages: the upstream never gets it.
var errGRPCRefused = errors.New("refused by the rules on the call's first messages")

// grpcTurns bounds how often the rules judge one call again: a client
// that sends tiny messages must not have tempeh judge each.
const grpcTurns = 8

// grpcFirst holds each of a gRPC call's first messages back until it came
// whole, and lets it on only once check has passed what came so far, as
// body.text: until that is as much as the rules read of a body
// (engine.MaxBodyText), grpcTurns times at most, or the body ends; after
// that the body streams. The rules ran before the body, as a call that
// streams may wait for the answer before it sends anything; this way they
// still judge what it sends before the upstream gets it, and a client
// cannot get a body past them by labeling its request gRPC, nor by
// sending its payload after a message of nothing.
type grpcFirst struct {
	r     io.Reader
	max   int64 // of the body, what may be held for one message (limits.buffer_body)
	check func(text []byte) error
	// encoding is the call's grpc-encoding; refuse records a compressed
	// message tempeh cannot read, and ends the body where limits.body
	// is enforced.
	encoding string
	refuse   func(detail string) error
	inflate  grpcInflater
	text     []byte // the messages judged so far, without their prefixes
	turns    int    // judgements made
	held     []byte
	skip     int64 // what is left of a message longer than max: passed on as it comes
	err      error
}

func (g *grpcFirst) Read(p []byte) (int, error) {
	if len(g.held) == 0 && g.err == nil && g.skip == 0 && g.judging() {
		g.next()
	}
	if len(g.held) > 0 {
		n := copy(p, g.held)
		g.held = g.held[n:]
		return n, nil
	}
	if g.err != nil {
		return 0, g.err
	}
	if g.skip > 0 {
		n, err := g.r.Read(p[:min(int64(len(p)), g.skip)])
		g.skip -= int64(n)
		return n, err
	}
	return g.r.Read(p)
}

func (g *grpcFirst) judging() bool {
	return g.turns < grpcTurns && len(g.text) < engine.MaxBodyText
}

// next reads one message, as its 5-byte prefix says how long it is, and
// no more, so a client that sends one message and waits is not waited for;
// max at most: the rest of a longer one passes on as it comes, and the
// next message after it. What is no message (a prefix that is none) is
// read up to max. Then the rules judge all that came, unless it added
// nothing.
func (g *grpcFirst) next() {
	want := int64(5)
	msg := make([]byte, 0, 64)
	var err error
	for int64(len(msg)) < min(want, g.max) {
		chunk := make([]byte, min(min(want, g.max)-int64(len(msg)), 32<<10))
		var n int
		n, err = g.r.Read(chunk)
		msg = append(msg, chunk[:n]...)
		if want == 5 && len(msg) >= 5 {
			if msg[0] <= 1 { // uncompressed or compressed, as gRPC marks it
				want = 5 + int64(binary.BigEndian.Uint32(msg[1:5]))
			} else {
				want = g.max
			}
		}
		if err != nil {
			break // the end, or the body refused on the way: judged as far as it came
		}
	}
	if err == nil && len(msg) >= 5 && int64(len(msg)) < want {
		g.skip = want - int64(len(msg)) // the rest of it is no message of its own
	}
	if err == nil || errors.Is(err, io.EOF) {
		p := grpcPayload(msg)
		if len(msg) >= 5 && msg[0] == 1 && len(p) > 0 {
			// Compressed: judged as the upstream reads it. What tempeh
			// cannot read would show the rules nothing.
			if out, ok := g.inflate.inflate(g.encoding, p, int64(len(msg)) >= want); ok {
				p = out
			} else if g.refuse != nil {
				enc := g.encoding
				if len(enc) > 32 {
					enc = enc[:32]
				}
				if rerr := g.refuse(fmt.Sprintf("a compressed gRPC message (grpc-encoding %q) tempeh cannot read", enc)); rerr != nil {
					g.err = rerr
					return
				}
			}
		}
		if len(p) > 0 {
			// A message that adds nothing (an empty one) is not judged,
			// nor counted: empty messages must not use up the turns.
			g.turns++
			g.text = append(g.text, p...)
			if cerr := g.check(g.text); cerr != nil {
				g.err = cerr
				return
			}
		}
	}
	g.held, g.err = msg, err
}

// grpcInflate is a compressed gRPC message's payload as the upstream reads
// it (grpcInflater.inflate), for one message.
func grpcInflate(encoding string, p []byte, whole bool) (out []byte, ok bool) {
	var f grpcInflater
	return f.inflate(encoding, p, whole)
}

// grpcInflater inflates a call's compressed messages with one reader of
// each kind, reset for each: a reader holds tens of KB, and a body of many
// tiny compressed messages must not cost that each.
type grpcInflater struct {
	gz *gzip.Reader
	zl io.ReadCloser // zlib's, a zlib.Resetter
}

// inflate is a compressed gRPC message's payload as the upstream reads
// it, by the call's grpc-encoding (gzip or deflate), engine.MaxBodyText
// bytes at most. ok is false where tempeh cannot read it: another
// encoding, none, or a payload that is not what it says. A message cut
// short (not whole: longer than tempeh holds) gives what came out of it,
// nothing where the cut came before the end of its header.
func (f *grpcInflater) inflate(encoding string, p []byte, whole bool) (out []byte, ok bool) {
	var zr io.Reader
	var err error
	src := bytes.NewReader(p)
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip":
		if f.gz == nil {
			f.gz, err = gzip.NewReader(src) // every member, as the upstream's reader takes them
		} else {
			err = f.gz.Reset(src)
		}
		zr = f.gz
	case "deflate":
		if f.zl == nil {
			f.zl, err = zlib.NewReader(src)
		} else {
			err = f.zl.(zlib.Resetter).Reset(src, nil)
		}
		zr = f.zl
	default:
		return nil, false
	}
	cut := func(err error) bool { return !whole && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) }
	if err != nil {
		// A reader that failed to start is nil, made anew next time; one
		// that failed a Reset takes the next.
		return nil, cut(err)
	}
	out, err = io.ReadAll(io.LimitReader(zr, engine.MaxBodyText))
	if err != nil && !cut(err) {
		return nil, false
	}
	return out, true
}

// grpcPayload is a gRPC message without its prefix, for body.text; what
// has no prefix of a message (a request that only says it is gRPC) as it
// came.
func grpcPayload(b []byte) []byte {
	if len(b) >= 5 && b[0] <= 1 {
		return b[5:]
	}
	return b
}

// The RPC wire formats besides gRPC whose messages go in gRPC's envelopes
// (rpcKind): Connect's streaming calls, which name their compression in
// Connect-Content-Encoding, and gRPC-Web, binary or as base64 text, which
// names it in Grpc-Encoding as gRPC does. Their servers (connect-go,
// Envoy's grpc_web filter, grpcwebproxy) take what the client chose, so
// the rules read the messages as those servers do.
const (
	rpcNone        = iota
	rpcGRPC        // application/grpc, as text: gRPC's own, after any space
	rpcConnect     // application/connect+proto, +json, ...
	rpcGRPCWeb     // application/grpc-web, application/grpc-web+proto
	rpcGRPCWebText // application/grpc-web-text, application/grpc-web-text+proto
)

// rpcKind tells which of them a Content-Type is, by its start, in any
// case and after any space (mime.ParseMediaType, which Connect's servers
// fall back on, trims Unicode's too): Connect's servers take
// application/connect+ and any codec, grpcwebproxy any type that starts
// with application/grpc-web(-text). The body text reads by it; what goes
// to the upstream as a gRPC call is isGRPCType's.
func rpcKind(ct string) int {
	ct = strings.ToLower(strings.TrimLeftFunc(ct, unicode.IsSpace))
	switch {
	case strings.HasPrefix(ct, "application/connect+"):
		return rpcConnect
	case strings.HasPrefix(ct, "application/grpc-web-text"):
		return rpcGRPCWebText
	case strings.HasPrefix(ct, "application/grpc-web"):
		return rpcGRPCWeb
	case strings.HasPrefix(ct, "application/grpc"):
		return rpcGRPC
	}
	return rpcNone
}

// rpcBodyText is what the buffered start of a body (data; text: as
// body.Start made it of data, Content-Encoding undone) says to the rules
// when it is, or may be read as, an RPC call's: gRPC's, Connect's or
// gRPC-Web's by its type, or any body whose grpc-encoding says its
// messages come compressed, which a gRPC server may take whatever its
// type (gRPC's C core checks the method and te: trailers). ok is false
// for a body that is none of these: text stays as it is.
//
// The rules read it every way an upstream may: its messages as the RPC
// server reads them (grpcText), from the body as it came and, under
// Content-Encoding, from the body with that undone (a server behind a
// filter that decompresses requests); gRPC-Web text base64-decoded, and
// also as binary messages where it starts as one (a gRPC server that
// takes any type); and the body as it is where an upstream that speaks no
// RPC may read it so. Each reading gets its share of body.text.
// unreadable names a compressed message tempeh cannot read.
func rpcBodyText(h http.Header, data, text []byte) (out []byte, ok bool, unreadable string) {
	kind := rpcKind(h.Get("Content-Type"))
	header, enc := "grpc-encoding", h.Get("Grpc-Encoding")
	if kind == rpcConnect {
		header, enc = "connect-content-encoding", h.Get("Connect-Content-Encoding")
	}
	typed := kind != rpcNone || grpcTyped(h)
	if !typed && !grpcCompressing(enc) {
		return nil, false, ""
	}
	ce := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	undone := ce != "" && ce != "identity" // what body.Start made of it may differ
	var reads [][]byte
	messages := func(src []byte) {
		t, bad := grpcText(header, enc, src)
		if bad != "" && unreadable == "" {
			unreadable = bad
		}
		reads = append(reads, t)
	}
	framed := func(b []byte) bool { return len(b) >= 5 && b[0] <= 1 }
	raw := !typed || undone
	if kind == rpcGRPCWebText {
		dec, clean := grpcWebText(data)
		if undone {
			// A server that undoes Content-Encoding first finds the
			// base64 in what body.Start made of the body; one that does
			// not, in the body as it came.
			d2, c2 := grpcWebText(text)
			messages(d2)
			clean = clean || c2
		}
		messages(dec)
		if framed(data) {
			messages(data)
		}
		raw = raw || !clean // base64 that is none: read its own way, or not at all
	} else {
		messages(data)
		if undone && framed(text) {
			messages(text)
		}
	}
	if raw {
		reads = append(reads, text)
	}
	return shareText(reads, engine.MaxBodyText), true, unreadable
}

// shareText is the readings of one body, each as much of max as an even
// share allows, what one leaves over to those after it; a reading the
// same as one before counts once.
func shareText(reads [][]byte, max int) []byte {
	var uniq [][]byte
	for _, r := range reads {
		if len(r) > 0 && !slices.ContainsFunc(uniq, func(u []byte) bool { return bytes.Equal(u, r) }) {
			uniq = append(uniq, r)
		}
	}
	if len(uniq) == 1 {
		return uniq[0][:min(len(uniq[0]), max)]
	}
	out := make([]byte, 0, max)
	for i, r := range uniq {
		share := (max - len(out)) / (len(uniq) - i)
		out = append(out, r[:min(len(r), share)]...)
	}
	return out
}

// grpcWebText decodes a gRPC-Web-text body: base64. A client may send it
// in pieces, each padded, so each group of four is decoded on its own, as
// Envoy decodes it. Spaces, tabs and line breaks are skipped and the URL
// alphabet's - and _ read as + and /, as the most lenient decoders read
// them (.NET's, Node's): an upstream that refuses them gets nothing past
// the rules. A body cut short (by limits.buffer_body) decodes as far as
// it came. clean is false where the decoding stopped at what is no
// base64: the upstream reads that differently or not at all.
func grpcWebText(src []byte) (out []byte, clean bool) {
	out = make([]byte, 0, len(src)/4*3+3)
	var q [4]byte
	var dec [3]byte
	n := 0
	for _, c := range src {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '-':
			c = '+'
		case '_':
			c = '/'
		}
		if !isBase64(c) {
			return out, false
		}
		q[n] = c
		if n++; n == 4 {
			m, err := base64.StdEncoding.Decode(dec[:], q[:])
			if err != nil {
				return out, false
			}
			out = append(out, dec[:m]...)
			n = 0
		}
	}
	if n > 1 { // the end of a body cut short, or one sent without padding
		m, err := base64.RawStdEncoding.Decode(dec[:], q[:n])
		if err != nil {
			return out, false
		}
		out = append(out, dec[:m]...)
	}
	return out, true
}

// isBase64 reports whether c is of the standard base64 alphabet, padding
// included.
func isBase64(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '='
}

// grpcText is what the buffered start of a gRPC call's body says to the
// rules (body.text) where network.grpc is off for its host and it goes on
// as any request: its messages without their prefixes, a compressed one
// inflated by the call's grpc-encoding, as grpcFirst reads them; what is
// no message (a prefix that is none) as it came. The upstream may still
// be a gRPC server (an https:// one that offers h2), and compression must
// not hide a message from the rules there either. It reads the envelopes
// of Connect and gRPC-Web the same way; header names the one that gave
// the encoding. unreadable names a compressed message tempeh cannot read,
// "" where there is none; the text stops before it.
func grpcText(header, encoding string, data []byte) (text []byte, unreadable string) {
	var f grpcInflater
	for len(data) > 0 && len(text) < engine.MaxBodyText {
		if len(data) < 5 || data[0] > 1 {
			text = append(text, data...) // no message: as it came
			break
		}
		end := min(5+int64(binary.BigEndian.Uint32(data[1:5])), int64(len(data)))
		p := data[5:end]
		if data[0] == 1 && len(p) > 0 {
			out, ok := f.inflate(encoding, p, end == 5+int64(binary.BigEndian.Uint32(data[1:5])))
			if !ok {
				if len(encoding) > 32 {
					encoding = encoding[:32]
				}
				return text, fmt.Sprintf("a compressed gRPC message (%s %q) tempeh cannot read", header, encoding)
			}
			p = out
		}
		text = append(text, p...)
		data = data[end:]
	}
	return text[:min(len(text), engine.MaxBodyText)], ""
}

// grpcCompressing reports whether a grpc-encoding says the messages may
// come compressed: any but identity. Every gRPC implementation needs it
// to compress, and some take a call as gRPC whatever its Content-Type
// (gRPC's C core checks the method and te: trailers).
func grpcCompressing(encoding string) bool {
	e := strings.ToLower(strings.TrimSpace(encoding))
	return e != "" && e != "identity"
}

// grpcCheck judges a gRPC call again with what came of its first messages
// (decompressed) as body.text, as the rules judge other requests with the
// start of their body. Content-Encoding means nothing to gRPC, and is not
// applied. It counts nothing twice (Request.CountOnce): a rate or a
// correlation counts the call where it did not yet. The bots page and an
// earlier challenge's clearance hold as they did. What the rules would
// have refused, or challenged (a gRPC client solves no challenge), refuses
// the call: its body ends there, and the decision is theirs (noteLate).
// What they would have refused in shadow is noted.
func (s *Server) grpcCheck(rc *reqCtx) func([]byte) error {
	return func(text []byte) error {
		req := rc.lateReq // set before the body is read, only for a call that goes on
		if req == nil {
			return nil
		}
		req.SetBodyText(body.Start(nil, text, engine.MaxBodyText), req.Body.Type)
		d := s.evaluate(s.Engine.Rules(), req)
		s.botsTo(&req.Client, &d)
		s.clearDecision(rc, &d)
		switch {
		case d.Action == engine.ActionBlock || d.Action == engine.ActionChallenge:
			d.Action, d.ShadowAction = engine.ActionBlock, engine.ActionBlock
			d.Reason = "on the call's first messages: " + d.Reason
			rc.late.Store(&d)
			rc.bodyFailed.Store(true) // the client's doing, not the upstream's
			return errGRPCRefused
		case d.ShadowAction == engine.ActionBlock && rc.late.Load() == nil:
			rc.late.Store(&d)
		}
		return nil
	}
}

// noteLate puts what the rules said on a gRPC call's first messages
// (grpcCheck) into its decision: theirs where they refused it, with how
// far it had come (status: what the client got, 0 before the upstream was
// asked); their matches and a shadow block where they would have refused
// it in shadow. It reports whether the call was refused.
func (s *Server) noteLate(rc *reqCtx, status int) bool {
	late := rc.late.Load()
	if late == nil || rc.lateNoted {
		return false
	}
	rc.lateNoted = true
	d := &rc.decision
	if late.Action == engine.ActionBlock {
		*d = *late
		if status != 0 && !rc.bodyDenied {
			// The upstream answered before the first message came (a
			// stream it opens), and that answer reached the client; the
			// message never got there.
			d.Reason += fmt.Sprintf("; cut off after the upstream had answered %d", status)
		}
		return true
	}
	if status != 0 && d.ShadowAction != engine.ActionBlock && d.Action != engine.ActionBlock {
		s.Counters.ShadowBlocks.Add(1)
	}
	for _, m := range late.Matches {
		if !slices.ContainsFunc(d.Matches, func(o engine.Match) bool { return o.Rule == m.Rule }) {
			d.Matches = append(d.Matches, m)
		}
	}
	d.ShadowAction = engine.ActionBlock
	return false
}

// grpcNotTheUpstreams says whether a gRPC call's failing is the call's
// doing rather than its upstream's: any client may label a request gRPC,
// and an upstream that speaks no HTTP/2 fails it, so that must not open
// the waiting room or leave an address out. Only an upstream that cannot
// be reached, or does not answer in time, is at fault then.
func grpcNotTheUpstreams(rc *reqCtx, err error) bool {
	if rc == nil || !rc.grpc {
		return false
	}
	switch upstreamFailure(err) {
	case "connect", "timeout", "no_server":
		return false
	}
	return true
}

// lateRefused reports whether the rules refused a gRPC call on its first
// message.
func lateRefused(rc *reqCtx) bool {
	d := rc.late.Load()
	return d != nil && d.Action == engine.ActionBlock
}
