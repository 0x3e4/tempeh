package edge

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
)

// gRPC calls (network.grpc, docs "Network"): HTTP/2 requests with the
// Content-Type application/grpc. Where network.grpc is on for their host,
// they go to the upstream over HTTP/2 (grpcTransport), their bodies stream
// from the start (readBody), and what tempeh answers itself comes as a
// gRPC status (grpcAnswer).

// isGRPC reports whether r is a gRPC call: a POST over HTTP/2 or HTTP/3
// whose Content-Type is application/grpc or application/grpc+<codec>.
// gRPC-Web (application/grpc-web) is an ordinary HTTP request and passes
// as one.
func isGRPC(r *http.Request) bool {
	if r.ProtoMajor < 2 || r.Method != http.MethodPost {
		return false
	}
	ct := r.Header.Values("Content-Type")
	return len(ct) == 1 && isGRPCType(ct[0])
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

// isGRPCType reports whether a Content-Type is gRPC's: application/grpc,
// or application/grpc+<codec> (proto, json).
func isGRPCType(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && (mt == "application/grpc" || strings.HasPrefix(mt, "application/grpc+"))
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
			if out, ok := grpcInflate(g.encoding, p, int64(len(msg)) >= want); ok {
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
// it, by the call's grpc-encoding (gzip or deflate), engine.MaxBodyText
// bytes at most. ok is false where tempeh cannot read it: another
// encoding, none, or a payload that is not what it says. A message cut
// short (not whole: longer than tempeh holds) gives what came out of it.
func grpcInflate(encoding string, p []byte, whole bool) (out []byte, ok bool) {
	var zr io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip":
		zr, err = gzip.NewReader(bytes.NewReader(p)) // every member, as the upstream's reader takes them
	case "deflate":
		zr, err = zlib.NewReader(bytes.NewReader(p))
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	out, err = io.ReadAll(io.LimitReader(zr, engine.MaxBodyText))
	if err != nil && (whole || !errors.Is(err, io.ErrUnexpectedEOF)) {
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
