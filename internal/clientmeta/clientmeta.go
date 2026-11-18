// Package clientmeta reads OAuth Client ID Metadata Documents
// (draft-ietf-oauth-client-id-metadata-document): an MCP client names
// itself by an https URL, and the authorization server fetches the JSON
// document there to learn its name and where it may send people back to.
//
// The URL comes from whoever starts a sign-in, so fetching it is a request
// tempeh makes on a stranger's say-so: only to public addresses (checked on
// the address connected to, not on what the name resolved to once), port
// 443, no redirects, no proxy, a few kilobytes and seconds at most, a
// budget of fetches per person and in all, and a cache.
package clientmeta

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/netguard"
	"golang.org/x/net/publicsuffix"
)

const (
	maxURL       = 255
	maxDocument  = 5 << 10
	maxRedirects = 10
	maxName      = 100
	fetchTimeout = 5 * time.Second
	minCache     = 5 * time.Minute
	maxCache     = 24 * time.Hour
	defCache     = time.Hour
	failCache    = time.Minute
	maxEntries   = 200
	perUser      = 10 // fetches a minute
	inAll        = 60
)

// Client is what a client's document says, checked.
type Client struct {
	ID        string   // the URL, exactly
	Name      string   // as the client calls itself: shown on the consent page as its own claim
	Redirects []string // where it may send people back to
}

// Host is the client_id URL's host.
func (c Client) Host() string {
	u, _ := url.Parse(c.ID)
	if u == nil {
		return ""
	}
	return u.Hostname()
}

// LoopbackOnly reports whether the client only takes people back to the
// computer they are on (a desktop or command-line app): any program there
// could claim to be it.
func (c Client) LoopbackOnly() bool {
	return !slices.ContainsFunc(c.Redirects, func(r string) bool { return !loopback(r) })
}

// CheckID says what is wrong with a client_id that is a URL, or nil: https
// with a DNS name (no address, no port but 443), a path, nothing more.
func CheckID(id string) error {
	if len(id) > maxURL || !utf8.ValidString(id) || strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errors.New("client_id: an https URL of at most 255 characters")
	}
	u, err := url.Parse(id)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "":
		return errors.New("client_id: an https URL")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(id, "#"):
		return errors.New("client_id: no user, query or fragment")
	case u.Path == "" || u.Path == "/":
		return errors.New("client_id: a URL with a path")
	case strings.Contains(u.Path, "/./") || strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/.") || strings.HasSuffix(u.Path, "/.."):
		return errors.New("client_id: no dot segments")
	case u.Port() != "" && u.Port() != "443":
		return errors.New("client_id: port 443 only")
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return errors.New("client_id: a host name, not an address")
	}
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".") || host != strings.ToLower(host) {
		return errors.New("client_id: a lower-case host name with a domain")
	}
	return nil
}

// IsURL reports whether a client_id is meant as a metadata document URL.
func IsURL(id string) bool { return strings.HasPrefix(id, "https://") }

// CheckRedirect says what is wrong with a redirect URI a client lists, or
// nil: https anywhere, or http to the loopback address (RFC 8252); no
// fragment.
func CheckRedirect(r string) error {
	if len(r) > 2000 || !utf8.ValidString(r) || strings.ContainsFunc(r, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		return fmt.Errorf("redirect_uri %q: too long or not printable", clip(r))
	}
	u, err := url.Parse(r)
	switch {
	case err != nil || u.Host == "" || u.Opaque != "":
		return fmt.Errorf("redirect_uri %q: an absolute URL", clip(r))
	case u.Fragment != "" || strings.Contains(r, "#"):
		return fmt.Errorf("redirect_uri %q: no fragment", clip(r))
	case u.User != nil:
		return fmt.Errorf("redirect_uri %q: no user", clip(r))
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && loopback(r):
		return nil
	}
	return fmt.Errorf("redirect_uri %q: https, or http to 127.0.0.1, [::1] or localhost", clip(r))
}

// loopback reports whether r is an http URL to this computer.
func loopback(r string) bool {
	u, err := url.Parse(r)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

// RedirectAllowed reports whether a client may send people back to got:
// one of its redirect URIs exactly, or for a loopback one any port
// (RFC 8252 7.3: the port is picked when the app runs).
func RedirectAllowed(registered []string, got string) bool {
	if CheckRedirect(got) != nil {
		return false
	}
	for _, r := range registered {
		if r == got {
			return true
		}
		if loopback(r) && loopback(got) {
			ru, _ := url.Parse(r)
			gu, _ := url.Parse(got)
			if ru.Hostname() == gu.Hostname() && ru.Path == gu.Path && ru.RawQuery == gu.RawQuery {
				return true
			}
		}
	}
	return false
}

// SameSite reports whether two hosts belong to one site: the same
// registrable domain (eTLD+1), by the public suffix list.
func SameSite(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == b {
		return true
	}
	ra, err1 := publicsuffix.EffectiveTLDPlusOne(a)
	rb, err2 := publicsuffix.EffectiveTLDPlusOne(b)
	return err1 == nil && err2 == nil && ra == rb
}

// Parse checks a metadata document for the client_id it was fetched from
// (or, for a registration, the id given to it).
func Parse(id string, data []byte, registration bool) (Client, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return Client{}, errors.New("the client's metadata is not a JSON object")
	}
	str := func(k string) (string, bool, error) {
		raw, ok := doc[k]
		if !ok {
			return "", false, nil
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", true, fmt.Errorf("%s: a string", k)
		}
		return s, true, nil
	}
	list := func(k string) ([]string, bool, error) {
		raw, ok := doc[k]
		if !ok {
			return nil, false, nil
		}
		var s []string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, true, fmt.Errorf("%s: a list of strings", k)
		}
		return s, true, nil
	}
	if !registration {
		cid, there, err := str("client_id")
		if err != nil || !there || cid != id {
			return Client{}, errors.New("the client's metadata names another client_id than its URL")
		}
	}
	// A public client: no secret, nothing a secret would be for.
	for _, k := range []string{"client_secret", "client_secret_expires_at", "jwks", "jwks_uri"} {
		if _, there := doc[k]; there {
			return Client{}, fmt.Errorf("the client's metadata has %s: tempeh takes public clients only", k)
		}
	}
	if m, there, err := str("token_endpoint_auth_method"); err != nil || there && m != "none" {
		return Client{}, errors.New("token_endpoint_auth_method: none (a public client)")
	}
	// What else a client lists, it may use with other servers: claude.ai
	// names the JWT bearer grant too. It gets nothing here, as the token
	// endpoint takes authorization_code and refresh_token only.
	if g, there, err := list("grant_types"); err != nil || there && !slices.Contains(g, "authorization_code") {
		return Client{}, errors.New("grant_types: authorization_code is the one tempeh takes")
	}
	if r, there, err := list("response_types"); err != nil || there && !slices.Contains(r, "code") {
		return Client{}, errors.New("response_types: code is the one tempeh takes")
	}
	name, there, err := str("client_name")
	if err != nil || !there {
		return Client{}, errors.New("client_name: the name to show people")
	}
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxName || strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) // no bidi overrides or zero widths to fake a name
	}) {
		return Client{}, errors.New("client_name: 1 to 100 printable characters")
	}
	redirects, there, err := list("redirect_uris")
	if err != nil || !there || len(redirects) == 0 || len(redirects) > maxRedirects {
		return Client{}, errors.New("redirect_uris: 1 to 10 URLs")
	}
	for _, r := range redirects {
		if err := CheckRedirect(r); err != nil {
			return Client{}, err
		}
	}
	return Client{ID: id, Name: name, Redirects: redirects}, nil
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

type cached struct {
	c     Client
	err   error
	until time.Time
	used  time.Time
}

// Fetcher fetches and caches documents.
type Fetcher struct {
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	cache   map[string]*cached
	fetches map[string][]time.Time // by person, and "" for all
}

// New makes a Fetcher. A nil client fetches as the package says, from
// public addresses only.
func New(client *http.Client) *Fetcher {
	if client == nil {
		d := &net.Dialer{Timeout: fetchTimeout, Control: netguard.PublicControl}
		client = &http.Client{
			Timeout: fetchTimeout,
			Transport: &http.Transport{
				Proxy:                  nil, // straight there: a proxy would connect wherever the name says
				DialContext:            d.DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout:    fetchTimeout,
				ResponseHeaderTimeout:  fetchTimeout,
				MaxResponseHeaderBytes: 16 << 10,
				DisableCompression:     true, // the size bound counts what arrives
				ForceAttemptHTTP2:      true,
				MaxIdleConns:           10,
				IdleConnTimeout:        30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Fetcher{client: client, now: time.Now, cache: map[string]*cached{}, fetches: map[string][]time.Time{}}
}

// ErrBusy is returned when too many documents were fetched this minute.
var ErrBusy = errors.New("too many client documents fetched this minute: try again shortly")

// budget takes a fetch from user's and the overall budget, or says no.
func (f *Fetcher) budget(user string, now time.Time) bool {
	recent := func(k string) []time.Time {
		t := f.fetches[k]
		i := 0
		for i < len(t) && now.Sub(t[i]) >= time.Minute {
			i++
		}
		t = t[i:]
		if len(t) == 0 {
			delete(f.fetches, k)
		} else {
			f.fetches[k] = t
		}
		return t
	}
	if len(recent("")) >= inAll || len(recent("u:"+user)) >= perUser {
		return false
	}
	f.fetches[""] = append(f.fetches[""], now)
	f.fetches["u:"+user] = append(f.fetches["u:"+user], now)
	if len(f.fetches) > 1000 { // people who fetched a minute ago and left
		for k, t := range f.fetches {
			if k != "" && now.Sub(t[len(t)-1]) >= time.Minute {
				delete(f.fetches, k)
			}
		}
	}
	return true
}

// Get returns the client a client_id URL names, from the cache or fetched
// for user (who started the sign-in; it counts against their budget).
func (f *Fetcher) Get(ctx context.Context, id, user string) (Client, error) {
	if err := CheckID(id); err != nil {
		return Client{}, err
	}
	now := f.now()
	f.mu.Lock()
	if e, ok := f.cache[id]; ok && now.Before(e.until) {
		e.used = now
		f.mu.Unlock()
		return e.c, e.err
	}
	if !f.budget(user, now) {
		f.mu.Unlock()
		return Client{}, ErrBusy
	}
	f.mu.Unlock()

	c, ttl, err := f.fetch(ctx, id)
	if err != nil {
		ttl = failCache
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cache) >= maxEntries {
		var oldest string
		for k, e := range f.cache {
			if oldest == "" || e.used.Before(f.cache[oldest].used) {
				oldest = k
			}
		}
		delete(f.cache, oldest)
	}
	f.cache[id] = &cached{c: c, err: err, until: now.Add(ttl), used: now}
	return c, err
}

func (f *Fetcher) fetch(ctx context.Context, id string) (Client, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return Client{}, 0, errors.New("the client's metadata URL does not work")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "tempeh (client metadata)")
	resp, err := f.client.Do(req)
	if err != nil {
		var refused *netguard.RefusedError
		if errors.As(err, &refused) {
			return Client{}, 0, errors.New("the client's metadata URL leads to an address that is not public")
		}
		return Client{}, 0, errors.New("the client's metadata could not be fetched")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Client{}, 0, fmt.Errorf("the client's metadata URL answered %d", resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return Client{}, 0, errors.New("the client's metadata is not application/json")
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return Client{}, 0, errors.New("the client's metadata came compressed though it was asked not to")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil {
		return Client{}, 0, errors.New("the client's metadata could not be read")
	}
	if len(data) > maxDocument {
		return Client{}, 0, errors.New("the client's metadata is larger than 5 KiB")
	}
	c, err := Parse(id, data, false)
	if err != nil {
		return Client{}, 0, err
	}
	return c, cacheFor(resp.Header.Get("Cache-Control")), nil
}

// cacheFor is how long to keep a document: its max-age, within bounds.
func cacheFor(cc string) time.Duration {
	ttl := defCache
	for _, part := range strings.Split(cc, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(strings.ToLower(part)), "=")
		switch k {
		case "no-store", "no-cache":
			return minCache
		case "max-age":
			if n, err := strconv.Atoi(strings.Trim(v, `"`)); err == nil && n >= 0 {
				ttl = time.Duration(n) * time.Second
			}
		}
	}
	return min(max(ttl, minCache), maxCache)
}
