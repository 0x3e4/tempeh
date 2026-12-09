package cache

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Outcome is what the cache did for a request.
type Outcome string

const (
	Hit         Outcome = "hit"         // answered from the cache, fresh
	Miss        Outcome = "miss"        // not kept: asked upstream (and kept, if it may be)
	Expired     Outcome = "expired"     // kept, past its time: asked upstream anew
	Revalidated Outcome = "revalidated" // kept, past its time: the upstream said it still holds (304)
	Updating    Outcome = "updating"    // kept, past its time: given while it is asked again (stale-while-revalidate)
	Stale       Outcome = "stale"       // kept, past its time: given since the upstream failed (stale-if-error)
	Bypass      Outcome = "bypass"      // a request the cache does not answer (Reason says why)
	Dynamic     Outcome = "dynamic"     // asked upstream; its answer may not be kept (Reason says why)
)

// Served reports whether the answer came from the cache without asking
// the upstream for this request.
func (o Outcome) Served() bool { return o == Hit || o == Updating || o == Stale }

// Ask is a request's part in the cache: under what it is kept, by which
// policy; the transport fills in what it did.
type Ask struct {
	// Site is the host the answer is of: a request that changes something
	// there (a POST that succeeds) drops what is kept of its address
	// under every Scope of the Site.
	Site string
	// Scope is what else the upstream is asked besides the address and
	// the headers the transport keys itself (keyedHeaders): which upstream,
	// in which form.
	Scope string
	// Path is the visitor's path, normalized: what a purge names.
	Path   string
	Policy Policy

	Outcome   Outcome
	Reason    string // why it bypassed the cache, or its answer was not kept
	Collapsed bool   // it waited for another request of the address, and got its answer
	// Sent and Answered are when this request went upstream and when the
	// upstream's header came, if it went: how long the upstream took, not
	// the cache.
	Sent, Answered time.Time
}

type askKey struct{}

// With is ctx carrying the request's part in the cache. A request without
// one goes upstream as it is.
func With(ctx context.Context, a *Ask) context.Context { return context.WithValue(ctx, askKey{}, a) }

// The bounds of a request asking the upstream for the cache.
const (
	// revalidateWithin bounds a request that asks the upstream again in the
	// background (stale-while-revalidate).
	revalidateWithin = 2 * time.Minute
	// fillWithin bounds reading an answer to keep it: a body that comes
	// slower is passed on as it comes, and not kept.
	fillWithin = 30 * time.Second
	// fillChunk is how much of a body is read at a time.
	fillChunk = 32 << 10
)

// Transport answers the requests that carry an Ask from Store, and sends
// the rest, and what it does not hold, to Next.
type Transport struct {
	Next  http.RoundTripper
	Store *Store
	// Background is the context a request asking the upstream again in the
	// background runs in, given the request's (default: none of its
	// values). Its deadline is the transport's.
	Background func(context.Context) context.Context
}

// RoundTrip answers r from the store, or asks the upstream: once for all
// the requests of an address that come while it is asked.
func (t *Transport) RoundTrip(r *http.Request) (resp *http.Response, err error) {
	a, _ := r.Context().Value(askKey{}).(*Ask)
	if a == nil || t.Store == nil {
		return t.Next.RoundTrip(r)
	}
	if reason := eligible(r, a.Policy); reason != "" {
		a.Outcome, a.Reason = Bypass, reason
		resp, err = t.send(r, a)
		if err == nil && !safe(r.Method) && resp.StatusCode < 400 {
			t.invalidate(a.Site, r, resp) // RFC 9111 4.4
		}
		return resp, err
	}
	if a.Policy.IgnoreCookies && r.Header.Get("Cookie") != "" {
		r = r.Clone(r.Context()) // a request is never changed in place
		r.Header.Del("Cookie")
	}
	if a.Policy.IgnoreCookies {
		// Asked without its cookies, the upstream may start a session: that
		// cookie would take the place of the visitor's own.
		defer func() {
			if resp != nil {
				resp.Header.Del("Set-Cookie")
			}
		}()
	}
	k := Key{Site: a.Site, Scope: a.Scope + keyed(r), URI: r.URL.RequestURI(), Path: a.Path}
	e, pass := t.Store.lookup(k, r)
	now := t.Store.now()
	switch {
	case e != nil && e.fresh(now):
		a.Outcome = Hit
		return e.response(t.Store, r, now), nil
	case e != nil && e.staleFor(now) < e.swr:
		a.Outcome = Updating
		t.revalidate(k, e, r)
		return e.response(t.Store, r, now), nil
	case pass:
		a.Outcome, a.Reason = Dynamic, ReasonPass
		return t.send(r, a)
	case r.Method == http.MethodHead:
		a.Outcome = Miss // not worth a wait, nor kept: a GET fills the cache
		if e != nil {
			a.Outcome = Expired
		}
		return t.send(r, a)
	}
	f, leader := t.Store.join(k)
	if leader {
		return t.fetch(r, k, e, a, f)
	}
	select {
	case <-f.done:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	// The other request is answered: its answer is kept, or it is not.
	now = t.Store.now()
	if got, _ := t.Store.lookup(k, r); got != nil {
		switch {
		case got.fresh(now):
			a.Outcome, a.Collapsed = Hit, true
			return got.response(t.Store, r, now), nil
		case f.failed && got.staleFor(now) < got.sie:
			a.Outcome, a.Collapsed = Stale, true
			return got.response(t.Store, r, now), nil
		}
	}
	// Not for this request (another variant, an answer not kept, a
	// failure): it goes upstream itself, as it would without the cache.
	a.Outcome = Miss
	return t.send(r, a)
}

// send asks the upstream, noting when for a.
func (t *Transport) send(r *http.Request, a *Ask) (*http.Response, error) {
	a.Sent = time.Now()
	resp, err := t.Next.RoundTrip(r)
	a.Answered = time.Now()
	return resp, err
}

// safe reports whether a method changes nothing (RFC 9110 9.2.1).
func safe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// invalidate drops what is kept of the address a request that changes
// something was sent to, and of those its answer names on the same host
// (Location, Content-Location).
func (t *Transport) invalidate(site string, r *http.Request, resp *http.Response) {
	uris := []string{r.URL.RequestURI()}
	for _, h := range []string{"Location", "Content-Location"} {
		v := resp.Header.Get(h)
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || u.Host != "" && !strings.EqualFold(u.Host, r.Host) {
			continue
		}
		if u.Path != "" {
			uris = append(uris, r.URL.ResolveReference(u).RequestURI())
		}
	}
	t.Store.Invalidate(site, uris)
}

// keyedHeaders are request headers an app may answer by that a cache in
// front of it would otherwise not tell apart: where the visitor came, by
// which name, port and mount (an app writes its links and redirects by
// them), and which page or method it really asked for (routing by
// X-Original-URL, method overrides). A request is kept apart by what it
// says in them, so whoever sends them gets an answer of their own and
// gives it to no one else.
var keyedHeaders = []string{"X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Prefix", "X-Forwarded-Port",
	"X-Forwarded-Server", "X-Forwarded-Ssl", "X-Forwarded-Scheme", "X-Forwarded-Uri", "X-Original-Url",
	"X-Rewrite-Url", "X-Original-Host", "X-Host", "X-Http-Method-Override", "X-Http-Method", "X-Method-Override",
	"Forwarded"}

// keyed is what r says in its Host and keyedHeaders, as a part of its key.
func keyed(r *http.Request) string {
	var b strings.Builder
	b.WriteString("\x00host=")
	b.WriteString(r.Host)
	for _, name := range keyedHeaders {
		if vs := r.Header.Values(name); len(vs) > 0 {
			b.WriteString("\x00")
			b.WriteString(name)
			b.WriteByte('=')
			b.WriteString(strings.Join(vs, ","))
		}
	}
	return b.String()
}

// conditionals are a client's own conditions; the cache asks for the
// whole answer, to keep it, and answers them itself (notModified).
var conditionals = []string{"If-None-Match", "If-Modified-Since"}

// fetch asks the upstream for k, as the one request of its flight f, and
// keeps the answer if it may be kept. old is what is kept of k past its
// time, if anything: asked again with its validators, given if the
// upstream fails within its stale-if-error.
func (t *Transport) fetch(r *http.Request, k Key, old *entry, a *Ask, f *flight) (resp *http.Response, err error) {
	failed := true
	defer func() { t.Store.land(k, f, failed) }()
	out := r.Clone(r.Context())
	for _, h := range conditionals {
		out.Header.Del(h)
	}
	asked := false
	if old != nil {
		etag, modified := old.validators()
		if etag != "" {
			out.Header.Set("If-None-Match", etag)
		}
		if modified != "" {
			out.Header.Set("If-Modified-Since", modified)
		}
		asked = etag != "" || modified != ""
	}
	gen := t.Store.Generation() // a purge while it is on its way: not kept
	requested := t.Store.now()
	resp, err = t.send(out, a)
	received := t.Store.now()
	a.Outcome = Miss
	if old != nil {
		a.Outcome = Expired
	}
	if err != nil && r.Context().Err() != nil {
		// The visitor went away: no fault of the upstream. Those waiting
		// ask it themselves.
		failed = false
		return nil, err
	}
	if err != nil || upstreamFailed(resp.StatusCode) {
		if old != nil && old.staleFor(received) < old.sie {
			if err == nil {
				resp.Body.Close()
			}
			a.Outcome = Stale
			return old.response(t.Store, r, received), nil
		}
		return resp, err
	}
	failed = false
	if resp.StatusCode == http.StatusNotModified && asked {
		return t.refreshed(r, out, resp, old, a, gen, f, requested, received), nil
	}
	if resp.StatusCode == http.StatusNotModified {
		return resp, nil // the upstream's own: nothing to keep, and no one else's to give
	}
	kp, reason := decide(out, resp, a.Policy, requested, received)
	if reason == "" && resp.ContentLength > t.Store.MaxObject() {
		reason = ReasonTooLarge
	}
	if reason != "" {
		a.Outcome, a.Reason = Dynamic, reason
		t.Store.markPass(k)
		if old != nil {
			t.Store.drop(old)
		}
		return notModified(r, resp), nil
	}
	// What was read stays in the fill budget until the client has it, or
	// until it is kept: slow clients cannot hold more than the budget.
	body, release, reason, rerr := t.fill(resp.Body)
	switch {
	case rerr != nil:
		// The body broke off: the client gets what came, and the break.
		a.Outcome, a.Reason = Dynamic, ReasonUnfinished
		resp.Body = &releasing{prefix: bytes.NewReader(body), rest: errReader{rerr}, Closer: resp.Body, release: release}
		failed = true
		return resp, nil
	case reason != "":
		// Too large, too slow, or no room to read it now: it streams on.
		a.Outcome, a.Reason = Dynamic, reason
		if reason == ReasonTooLarge {
			t.Store.markPass(k)
		}
		resp.Body = &releasing{prefix: bytes.NewReader(body), rest: resp.Body, Closer: resp.Body, release: release}
		return resp, nil
	}
	resp.Body.Close()
	e := newEntry(k, out, resp.StatusCode, resp.Header, body, kp, received)
	if !t.Store.putSince(e, gen, f) {
		// Not kept (a request changed the address meanwhile, or no room
		// beside what slow clients read): this request's own, in the budget.
		resp = e.response(nil, r, received)
		if resp.Body == http.NoBody {
			release()
		} else {
			resp.Body = &releasing{prefix: resp.Body, Closer: resp.Body, release: release}
		}
		return resp, nil
	}
	release() // kept: it counts in the store from here
	if old != nil && !old.sameVariant(e) {
		t.Store.drop(old) // this request's answer now: the old one would hide it
	}
	return e.response(t.Store, r, received), nil
}

// releasing is a body whose first part, prefix, was read into the fill
// budget, and rest what follows (nil: nothing). The room goes back once
// the client has read the prefix, or closed the body: not held for the
// rest of a long download.
type releasing struct {
	prefix, rest io.Reader
	io.Closer
	release func()
	once    sync.Once
}

func (b *releasing) Read(p []byte) (int, error) {
	if b.prefix != nil {
		n, err := b.prefix.Read(p)
		if err != io.EOF {
			return n, err
		}
		b.prefix = nil // its memory too
		b.once.Do(b.release)
		if n > 0 {
			return n, nil
		}
	}
	if b.rest == nil {
		return 0, io.EOF
	}
	return b.rest.Read(p)
}

func (b *releasing) Close() error {
	b.once.Do(b.release)
	return b.Closer.Close()
}

// fill reads a body to keep it: up to the largest answer kept, within
// fillWithin, while the store's room for answers being read lasts. reason
// says why it stopped before the end, if it did; release gives the room
// back.
func (t *Transport) fill(body io.Reader) (got []byte, release func(), reason string, err error) {
	max := t.Store.MaxObject()
	var held int64
	release = func() { t.Store.unreserve(held) }
	deadline := time.Now().Add(fillWithin)
	buf := make([]byte, fillChunk)
	for {
		if int64(len(got)) > max {
			return got, release, ReasonTooLarge, nil
		}
		if time.Now().After(deadline) {
			return got, release, ReasonSlow, nil
		}
		if !t.Store.reserve(fillChunk) {
			return got, release, ReasonBusy, nil
		}
		held += fillChunk
		n, rerr := body.Read(buf)
		got = append(got, buf[:n]...)
		if rerr == io.EOF {
			if int64(len(got)) > max {
				return got, release, ReasonTooLarge, nil
			}
			return got, release, "", nil
		}
		if rerr != nil {
			return got, release, "", rerr
		}
	}
}

// refreshed is the answer old, which the upstream said still holds (304,
// resp): its header updated by resp's (RFC 9111 4.3.4) and kept anew, if
// it may still be kept.
func (t *Transport) refreshed(r, out *http.Request, resp *http.Response, old *entry, a *Ask, gen uint64, f *flight, requested, received time.Time) *http.Response {
	resp.Body.Close()
	h := old.header.Clone()
	for name, vs := range resp.Header {
		if !keptFromOld[name] {
			h[name] = vs
		}
	}
	a.Outcome = Revalidated
	// Decided by the 304's Age too: it may come through another cache.
	kp, reason := decide(out, &http.Response{StatusCode: old.status, Header: h}, a.Policy, requested, received)
	e := newEntry(old.key, out, old.status, h, old.body, kp, received)
	if reason != "" {
		// No longer to be kept: this request gets it, as the upstream now
		// says, and no one else.
		a.Reason = reason
		t.Store.drop(old)
		t.Store.markPass(old.key)
		return e.response(t.Store, r, received)
	}
	t.Store.putSince(e, gen, f)
	if !old.sameVariant(e) {
		t.Store.drop(old)
	}
	return e.response(t.Store, r, received)
}

// keptFromOld are the header fields a 304 does not change of the answer
// it confirms: those of its body.
var keptFromOld = map[string]bool{"Content-Length": true, "Content-Encoding": true, "Content-Type": true,
	"Content-Range": true, "Transfer-Encoding": true}

// revalidate asks the upstream for k again in the background, unless a
// request of k is on its way already: old is given meanwhile.
func (t *Transport) revalidate(k Key, old *entry, r *http.Request) {
	f, leader := t.Store.join(k)
	if !leader {
		return
	}
	bg := context.Background()
	if t.Background != nil {
		bg = t.Background(r.Context())
	}
	ctx, cancel := context.WithTimeout(bg, revalidateWithin)
	out := r.Clone(ctx)
	out.Method = http.MethodGet
	a := &Ask{Site: k.Site, Scope: k.Scope}
	if parent, ok := r.Context().Value(askKey{}).(*Ask); ok {
		a.Policy = parent.Policy
	}
	go func() {
		defer cancel()
		resp, err := t.fetch(out, k, old, a, f)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
}

// upstreamFailed reports whether a status says the upstream could not
// answer, so a stale answer may stand in (RFC 5861 4).
func upstreamFailed(status int) bool {
	return status == http.StatusInternalServerError || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// newEntry is the answer to out, as kept.
func newEntry(k Key, out *http.Request, status int, h http.Header, body []byte, kp kept, received time.Time) *entry {
	h = storedHeader(h)
	e := &entry{key: k, status: status, header: h, body: body, kept: kp, received: received,
		encoding: strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))}
	for _, name := range varyNames(h) {
		e.vary = append(e.vary, name)
		e.varied = append(e.varied, varyValue(out, name))
	}
	keep := max(kp.swr, kp.sie)
	if etag, modified := e.validators(); etag != "" || modified != "" {
		keep = max(keep, min(kp.lifetime, keepForRevalidation))
	}
	e.until = received.Add(kp.lifetime - kp.initialAge + keep)
	return e
}

// response is the answer e gives r at now: a copy, with its age, without
// a body for a HEAD, and 304 where r's conditions hold. Its body counts
// in s while it is read (Store.reading); with s nil, it counts nowhere.
func (e *entry) response(s *Store, r *http.Request, now time.Time) *http.Response {
	h := e.header.Clone()
	h.Set("Age", strconv.FormatInt(int64(e.age(now)/time.Second), 10))
	resp := &http.Response{Status: strconv.Itoa(e.status) + " " + http.StatusText(e.status), StatusCode: e.status,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h, Request: r,
		ContentLength: int64(len(e.body)), Body: http.NoBody}
	switch {
	case r.Method == http.MethodHead:
	case s != nil:
		resp.Body = s.reading(e)
	default:
		resp.Body = io.NopCloser(bytes.NewReader(e.body))
	}
	return notModified(r, resp)
}

// notModified is resp, or 304 in its place where it is a 200 and the
// client's conditions (If-None-Match, else If-Modified-Since) say it has
// it already (RFC 9110 13.2.2).
func notModified(r *http.Request, resp *http.Response) *http.Response {
	if resp.StatusCode != http.StatusOK {
		return resp
	}
	h := resp.Header
	match := false
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		match = etagListed(inm, h.Get("ETag"))
	} else if ims := r.Header.Get("If-Modified-Since"); ims != "" {
		since, err1 := http.ParseTime(ims)
		modified, err2 := http.ParseTime(h.Get("Last-Modified"))
		match = err1 == nil && err2 == nil && !modified.After(since)
	}
	if !match {
		return resp
	}
	resp.Body.Close()
	out := http.Header{}
	// What a 304 carries (RFC 9110 15.4.5).
	for _, name := range []string{"Cache-Control", "Content-Location", "Date", "ETag", "Expires", "Vary", "Last-Modified", "Age"} {
		for _, v := range h.Values(name) {
			out.Add(name, v)
		}
	}
	return &http.Response{Status: "304 Not Modified", StatusCode: http.StatusNotModified, Proto: resp.Proto,
		ProtoMajor: resp.ProtoMajor, ProtoMinor: resp.ProtoMinor, Header: out, Request: r, Body: http.NoBody}
}

// etagListed reports whether the If-None-Match list holds etag, compared
// weakly (RFC 9110 8.8.3.2).
func etagListed(list, etag string) bool {
	if etag == "" {
		return false
	}
	if strings.TrimSpace(list) == "*" {
		return true
	}
	weak := func(s string) string { return strings.TrimPrefix(strings.TrimSpace(s), "W/") }
	for _, tag := range strings.Split(list, ",") {
		if weak(tag) == weak(etag) {
			return true
		}
	}
	return false
}

// errReader fails every read with err.
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
