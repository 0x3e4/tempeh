package cache

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Policy is how the answers of a request are kept: the host's, or a
// rule's for its path.
type Policy struct {
	// TTL is a rule's: how long to keep an answer of its paths, whatever
	// the upstream says of it, unless it forbids keeping it (no-store,
	// private, no-cache, a cookie set). 0 keeps only what the upstream
	// makes public, for as long as it says.
	TTL time.Duration
	// IgnoreCookies is a rule's: its paths are the same for everyone. The
	// request goes upstream without its cookies, so what is kept is what
	// anyone gets, and a request with cookies is answered from it too.
	IgnoreCookies bool
	// StaleIfError is how long past its time an answer stands in for an
	// upstream that fails, unless the upstream says otherwise
	// (stale-if-error, must-revalidate, proxy-revalidate, s-maxage).
	StaleIfError time.Duration
}

// Reasons a request is not answered from the cache (Ask.Reason with
// Bypass), or its answer is not kept (with Dynamic).
const (
	ReasonMethod        = "method"
	ReasonAuthorization = "authorization"
	ReasonCookie        = "cookie"
	ReasonRange         = "range"
	ReasonConditional   = "conditional"
	ReasonUpgrade       = "upgrade"
	ReasonBody          = "body"
	ReasonPass          = "pass"        // its address answered with what is not kept, a little ago
	ReasonCredentials   = "credentials" // a header that says who the visitor is (credentialHeaders)

	ReasonStatus       = "status"
	ReasonControl      = "cache_control" // unreadable, or no-store, private, no-cache
	ReasonNotPublic    = "not_public"    // neither public nor s-maxage, and no rule
	ReasonNoLifetime   = "no_lifetime"   // fresh for no time
	ReasonSetCookie    = "set_cookie"
	ReasonVary         = "vary" // Vary: *
	ReasonTooLarge     = "too_large"
	ReasonTrailer      = "trailer"
	ReasonUnfinished   = "unfinished" // its body did not read to the end
	ReasonContentRange = "content_range"
	ReasonStream       = "stream" // text/event-stream: it never ends
	ReasonSlow         = "slow"   // its body came slower than fillWithin
	ReasonBusy         = "busy"   // no room to read it now (the store's fill budget)
)

// eligible says why a request may not be answered from the cache, or ""
// if it may. A client's own Cache-Control (no-cache, max-age=0) is not
// asked: it would let anyone send every request past the cache.
func eligible(r *http.Request, p Policy) string {
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		return ReasonMethod
	case r.Header.Get("Authorization") != "":
		return ReasonAuthorization
	case r.Header.Get("Cookie") != "" && !p.IgnoreCookies:
		return ReasonCookie
	case slices.ContainsFunc(credentialHeaders, func(h string) bool { return r.Header.Get(h) != "" }):
		return ReasonCredentials
	case r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "":
		return ReasonRange
	case r.Header.Get("If-Match") != "" || r.Header.Get("If-Unmodified-Since") != "":
		return ReasonConditional
	case r.Header.Get("Upgrade") != "":
		return ReasonUpgrade
	case r.ContentLength != 0 || len(r.TransferEncoding) > 0:
		return ReasonBody
	}
	return ""
}

// credentialHeaders say who the visitor is, besides cookies and
// Authorization: API keys, and what a proxy that signed the visitor in
// in front tells the app (oauth2-proxy, Authelia, Cloudflare Access, a web
// server's Remote-User). An answer to such a request may be the visitor's
// own, even under a rule.
var credentialHeaders = []string{"X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token", "X-Id-Token",
	"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Preferred-Username", "X-Forwarded-Groups",
	"X-Forwarded-Access-Token", "X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Access-Token",
	"Remote-User", "Remote-Email", "Remote-Groups", "X-Remote-User", "X-Webauth-User", "X-Authenticated-User",
	"X-User", "X-User-Id", "X-Email", "Cf-Access-Jwt-Assertion", "X-Amz-Security-Token"}

// public are the statuses kept when the upstream makes them public (RFC
// 9110 15.1 lists those a cache may keep by heuristics; tempeh keeps them
// only on the upstream's word), byRule those a rule's TTL keeps: no
// errors, which a rule's long TTL would keep after the path came back.
var (
	public = map[int]bool{200: true, 203: true, 204: true, 300: true, 301: true, 302: true, 307: true,
		308: true, 404: true, 405: true, 410: true, 414: true, 501: true}
	byRule = map[int]bool{200: true, 203: true, 204: true, 301: true, 308: true}
)

// kept is what decide made of an answer that may be kept.
type kept struct {
	lifetime   time.Duration // fresh this long after it was made
	initialAge time.Duration // how old it was when it came (RFC 9111 4.2.3)
	swr, sie   time.Duration // stale-while-revalidate, stale-if-error
}

// decide says whether the answer resp to the request r may be kept under
// p, and for how long; reason says why not. requested and received are
// when r was sent and resp came.
func decide(r *http.Request, resp *http.Response, p Policy, requested, received time.Time) (k kept, reason string) {
	h := resp.Header
	cc, ok := parseControl(h)
	switch {
	case !ok || cc.has("no-store") || cc.has("private") || cc.has("no-cache"):
		return k, ReasonControl
	case len(h.Values("Set-Cookie")) > 0:
		return k, ReasonSetCookie
	case h.Get("Content-Range") != "":
		return k, ReasonContentRange
	case len(resp.Trailer) > 0 || h.Get("Trailer") != "":
		return k, ReasonTrailer
	case strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("Content-Type"))), "text/event-stream"):
		return k, ReasonStream
	}
	for _, name := range varyNames(h) {
		if name == "*" {
			return k, ReasonVary
		}
	}
	revalidate := cc.has("must-revalidate") || cc.has("proxy-revalidate")
	if p.TTL > 0 {
		if !byRule[resp.StatusCode] {
			return k, ReasonStatus
		}
		k.lifetime = p.TTL
	} else {
		if !public[resp.StatusCode] {
			return k, ReasonStatus
		}
		if !cc.has("public") && !cc.has("s-maxage") {
			return k, ReasonNotPublic
		}
		k.lifetime = min(lifetime(cc, h), maxLifetime)
		// s-maxage is proxy-revalidate as well (RFC 9111 5.2.2.10).
		revalidate = revalidate || cc.has("s-maxage")
	}
	k.initialAge = initialAge(h, requested, received)
	if k.lifetime <= k.initialAge {
		return k, ReasonNoLifetime
	}
	// What the upstream says of stale answers goes over the policy's: a
	// must-revalidate takes even its own stale-* back.
	if !cc.has("must-revalidate") && !cc.has("proxy-revalidate") {
		k.swr, _ = cc.seconds("stale-while-revalidate")
		var said bool
		if k.sie, said = cc.seconds("stale-if-error"); !said && !revalidate {
			k.sie = p.StaleIfError
		}
	}
	return k, ""
}

// maxLifetime caps how long an answer is fresh, as RFC 9111 1.2.2 caps
// delta-seconds: an Expires in the year 9999 would overflow the sums.
const maxLifetime = (1 << 31) * time.Second

// lifetime is how long an answer is fresh, by what its upstream said
// (RFC 9111 4.2.1): s-maxage, else max-age, else Expires less Date. 0 for
// none, an Expires that is no date, or a date past.
func lifetime(cc directives, h http.Header) time.Duration {
	if d, ok := cc.seconds("s-maxage"); ok {
		return d
	}
	if d, ok := cc.seconds("max-age"); ok {
		return d
	}
	if exp := h.Get("Expires"); exp != "" {
		e, err := http.ParseTime(exp)
		if err != nil {
			return 0
		}
		date, err := http.ParseTime(h.Get("Date"))
		if err != nil {
			return 0
		}
		return max(e.Sub(date), 0)
	}
	return 0
}

// initialAge is how old an answer was when it came (RFC 9111 4.2.3): what
// its Date says, or its Age and the time it took to come, whichever is
// more.
func initialAge(h http.Header, requested, received time.Time) time.Duration {
	var apparent time.Duration
	if date, err := http.ParseTime(h.Get("Date")); err == nil {
		apparent = max(received.Sub(date), 0)
	}
	var age time.Duration
	if v := strings.TrimSpace(h.Get("Age")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			age = time.Duration(min(n, 1<<31)) * time.Second
		}
	}
	corrected := age + max(received.Sub(requested), 0)
	return max(apparent, corrected)
}

// varyNames are the request headers an answer varies by, canonical.
func varyNames(h http.Header) []string {
	var names []string
	for _, line := range h.Values("Vary") {
		for _, n := range strings.Split(line, ",") {
			if n = strings.TrimSpace(n); n != "" {
				if n != "*" {
					n = http.CanonicalHeaderKey(n)
				}
				names = append(names, n)
			}
		}
	}
	return names
}

// varyValue is what a request says in the header name, its lines joined
// and its spaces made one, as a variant is told by.
func varyValue(r *http.Request, name string) string {
	return strings.Join(strings.Fields(strings.Join(r.Header.Values(name), ",")), " ")
}

// acceptsEncoding reports whether a request takes an answer in coding
// ("" or identity: as it is).
func acceptsEncoding(r *http.Request, coding string) bool {
	coding = strings.ToLower(strings.TrimSpace(coding))
	if coding == "" || coding == "identity" {
		return true
	}
	star := false
	for _, line := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(line, ",") {
			name, params, _ := strings.Cut(part, ";")
			name = strings.ToLower(strings.TrimSpace(name))
			q := 1.0
			for _, p := range strings.Split(params, ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
				if strings.EqualFold(strings.TrimSpace(k), "q") {
					if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
						q = f
					}
				}
			}
			switch name {
			case coding:
				return q > 0
			case "*":
				star = q > 0
			}
		}
	}
	return star
}
