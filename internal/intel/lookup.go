package intel

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/feed"
)

// Lookup is what a service is asked about one address, and how its answer
// becomes the fields rules read (client.lookups.<id>.<field>). It goes out
// only for clients tempeh already finds suspicious, in the background,
// within a budget (internal/lookup).
type Lookup struct {
	// URL is where it is asked: https, with {ip} once, in the path or as a
	// query value (or in the body). {key}, where the key goes in the path.
	URL string `yaml:"url"`
	// Method is GET (the default) or POST, which sends Body as a JSON
	// object; a value of it may be "{ip}" or "{key}", the key going there.
	Method string            `yaml:"method"`
	Body   map[string]string `yaml:"body"`
	// Key: "" sends none, optional sends it when set, required makes the
	// lookup wait for one.
	Key     string            `yaml:"key"`
	Headers map[string]string `yaml:"headers"`
	// NotFound are statuses that answer "nothing known" (404 by default).
	NotFound []int `yaml:"not_found"`
	// Cache is how long an answer is kept, unless tempeh.yaml says.
	Cache time.Duration `yaml:"cache"`
	// Page links to the address's page at the service ({ip}), for people;
	// it is never fetched.
	Page   string  `yaml:"page"`
	Note   string  `yaml:"note"`
	Fields []Field `yaml:"fields"`
	// IPv4Only: the service knows no IPv6 address; none is sent.
	IPv4Only bool `yaml:"ipv4_only"`
}

// Field is one value of an answer, as rules read it.
type Field struct {
	Name string `yaml:"name"`
	// From is where it is in the JSON answer: keys joined by dots.
	From string `yaml:"from"`
	// Type: bool, int, float, string, list (of strings, or of ints with
	// items: int) or count (how many a list holds).
	Type     string   `yaml:"type"`
	Items    string   `yaml:"items"`
	Enum     []string `yaml:"enum"`
	MaxLen   int      `yaml:"max_len"`
	MaxItems int      `yaml:"max_items"`
	Min      *float64 `yaml:"min"`
	Max      *float64 `yaml:"max"`
	Note     string   `yaml:"note"`
}

const (
	maxFields      = 16
	maxPathDepth   = 4
	defaultMaxLen  = 64
	maxMaxLen      = 256
	defaultItems   = 16
	maxMaxItems    = 32
	maxHeaders     = 8
	defaultCache   = 24 * time.Hour
	minLookupCache = time.Minute
	maxLookupCache = 30 * 24 * time.Hour
	// maxShipped bounds what a decision ships of one service's answer (see
	// shipped), for log systems' line and message limits.
	maxShipped = 4096
)

var (
	validField    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	validLookupID = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)
	validPathKey  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// fieldsTaken are names rules find on every service's answer.
	fieldsTaken = []string{"known", "found"}
	// headersTaken are headers a definition does not set: tempeh's, the
	// transport's, or ones that carry credentials of their own.
	headersTaken = []string{"host", "content-length", "transfer-encoding", "connection", "cookie", "authorization", "proxy-authorization", "te", "upgrade"}
)

// placeholder stand-ins while a URL is checked: words no real URL has.
const ipSpot = "tempeh-ip-placeholder-7c1e"

func (p *Provider) checkLookup() error {
	l := p.Lookup
	if !validLookupID.MatchString(p.ID) {
		// Its answers ship and are searched as lookup_<id>_<field>: an id
		// without - or _ keeps each name a plain identifier and one
		// service's names apart from another's.
		return fmt.Errorf("a service with a lookup has an id of lowercase letters and digits, starting with a letter, not %q", p.ID)
	}
	switch l.Method {
	case "":
		l.Method = "GET"
	case "GET", "POST":
	default:
		return fmt.Errorf("method %q: GET or POST", l.Method)
	}
	switch l.Key {
	case "", "optional", "required":
	default:
		return fmt.Errorf("key %q: optional, required, or left out", l.Key)
	}
	keyed := l.Key != ""
	if keyed && p.Key == nil {
		return fmt.Errorf("key: %s takes no key", p.ID)
	}
	raw := strings.ReplaceAll(strings.ReplaceAll(l.URL, "{key}", feed.KeySpot), "{ip}", ipSpot)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("url %q: https://, without a user", feed.Shown(l.URL))
	}
	if keyed && !p.KeyHost(u.Hostname()) {
		return fmt.Errorf("url: the key goes to %s only, not %s", strings.Join(p.Key.Hosts, ", "), u.Hostname())
	}
	if !feed.HostWithin(u.Hostname(), []string{asciiLower(u.Hostname())}) {
		return fmt.Errorf("url: the host must be plain ASCII")
	}
	// {key}: in the path (in_path) or the body, never in the host or query.
	keyInURL := strings.Contains(l.URL, "{key}")
	if keyInURL {
		switch {
		case !keyed || !p.Key.InPath:
			return fmt.Errorf("url: {key} where the key does not go in the path")
		case strings.Contains(u.Host+u.RawQuery+u.Fragment, feed.KeySpot) || !strings.Contains(u.EscapedPath(), feed.KeySpot):
			return fmt.Errorf("url: {key} in the path only")
		}
	}
	if u.Query().Has("key") || u.Query().Has("apikey") || u.Query().Has("api_key") || u.Query().Has("token") {
		return fmt.Errorf("url: no key in the query: name it in key, and tempeh sends it")
	}
	if strings.Contains(u.Host+u.Fragment, ipSpot) {
		return fmt.Errorf("url: {ip} in the path or a query value only")
	}
	ips := strings.Count(l.URL, "{ip}")
	keyInBody := false
	for k, v := range l.Body {
		if l.Method != "POST" {
			return fmt.Errorf("body: with method POST only")
		}
		if !validPathKey.MatchString(k) {
			return fmt.Errorf("body: %q is no plain name", k)
		}
		switch {
		case v == "{ip}":
			ips++
		case v == "{key}":
			if !keyed || !p.Key.InBody {
				return fmt.Errorf("body: {key} needs the key to send (key: optional or required) and key.in_body")
			}
			keyInBody = true
		case strings.ContainsAny(v, "{}"):
			return fmt.Errorf("body: %s: a value is {ip}, {key} or plain text", k)
		}
	}
	if ips != 1 {
		return fmt.Errorf("{ip} once, in the url or the body")
	}
	if keyed && !keyInURL && !keyInBody && p.Key.Header == "" {
		return fmt.Errorf("key: %s takes its key in the path: put {key} there, or in the body", p.ID)
	}
	if len(l.Headers) > maxHeaders {
		return fmt.Errorf("headers: %d at most", maxHeaders)
	}
	for k, v := range l.Headers {
		lk := strings.ToLower(k)
		if !validHeader.MatchString(k) || slices.Contains(headersTaken, lk) || p.Key != nil && strings.EqualFold(k, p.Key.Header) {
			return fmt.Errorf("headers: %q is not one a definition sets", k)
		}
		if strings.ContainsAny(v, "{}") || strings.ContainsFunc(v, func(c rune) bool { return c < ' ' || c == 0x7f || c > 0x7e }) {
			return fmt.Errorf("headers: %s: plain printable text, without placeholders", k)
		}
	}
	if len(l.NotFound) == 0 {
		l.NotFound = []int{404}
	}
	for _, s := range l.NotFound {
		if s < 400 || s > 499 || s == 401 || s == 403 || s == 429 {
			return fmt.Errorf("not_found: %d: a 4xx status other than 401, 403 and 429", s)
		}
	}
	if l.Cache == 0 {
		l.Cache = defaultCache
	}
	if l.Cache < minLookupCache || l.Cache > maxLookupCache {
		return fmt.Errorf("cache: from 1m to 720h")
	}
	if l.Page != "" {
		// A link people click, never fetched, but it hands the client's
		// address to whoever it names: a file of one's own links within the
		// service's own hosts. tempeh's definitions are vetted here and may
		// name the service's web app elsewhere (GreyNoise's viz.greynoise.io).
		pu, err := url.Parse(strings.ReplaceAll(l.Page, "{ip}", "203.0.113.1"))
		site, _ := url.Parse(p.Site)
		if err != nil || pu.Scheme != "https" || pu.Hostname() == "" || !strings.Contains(l.Page, "{ip}") {
			return fmt.Errorf("page: an https link with {ip}")
		}
		if !p.BuiltIn() && !(feed.HostWithin(pu.Hostname(), []string{u.Hostname()}) || site != nil && feed.HostWithin(pu.Hostname(), []string{site.Hostname()})) {
			return fmt.Errorf("page: an https link with {ip}, on the lookup's host or the site's")
		}
	}
	if len(l.Fields) == 0 || len(l.Fields) > maxFields {
		return fmt.Errorf("fields: 1 to %d", maxFields)
	}
	names := map[string]bool{}
	for i := range l.Fields {
		f := &l.Fields[i]
		if err := f.check(); err != nil {
			return err
		}
		if names[f.Name] {
			return fmt.Errorf("field %s: named twice", f.Name)
		}
		names[f.Name] = true
	}
	if n := shipped(l.Fields); n > maxShipped {
		return fmt.Errorf("fields: a decision would ship up to %d bytes of them, %d at most: lower max_len or max_items", n, maxShipped)
	}
	return nil
}

func (f *Field) check() error {
	if !validField.MatchString(f.Name) || slices.Contains(fieldsTaken, f.Name) {
		return fmt.Errorf("field %q: lowercase letters, digits and _, not known or found", f.Name)
	}
	parts := strings.Split(f.From, ".")
	if f.From == "" || len(parts) > maxPathDepth {
		return fmt.Errorf("field %s: from: the answer's keys, joined by dots, %d deep at most", f.Name, maxPathDepth)
	}
	for _, k := range parts {
		if !validPathKey.MatchString(k) {
			return fmt.Errorf("field %s: from: %q is no plain key", f.Name, k)
		}
	}
	switch f.Type {
	case "bool", "int", "float", "string", "count":
		if f.Items != "" {
			return fmt.Errorf("field %s: items goes with type list", f.Name)
		}
	case "list":
		switch f.Items {
		case "":
			f.Items = "string"
		case "string", "int":
		default:
			return fmt.Errorf("field %s: items: string or int", f.Name)
		}
	default:
		return fmt.Errorf("field %s: type %q: bool, int, float, string, list or count", f.Name, f.Type)
	}
	if len(f.Enum) > 0 && f.Type != "string" {
		return fmt.Errorf("field %s: enum goes with type string", f.Name)
	}
	if (f.Min != nil || f.Max != nil) && f.Type != "int" && f.Type != "float" {
		return fmt.Errorf("field %s: min and max go with int and float", f.Name)
	}
	if f.Min != nil && f.Max != nil && *f.Min > *f.Max {
		return fmt.Errorf("field %s: min above max", f.Name)
	}
	if f.MaxLen == 0 {
		f.MaxLen = defaultMaxLen
	}
	if f.MaxLen < 1 || f.MaxLen > maxMaxLen {
		return fmt.Errorf("field %s: max_len from 1 to %d", f.Name, maxMaxLen)
	}
	if f.MaxItems == 0 {
		f.MaxItems = defaultItems
	}
	if f.MaxItems < 1 || f.MaxItems > maxMaxItems {
		return fmt.Errorf("field %s: max_items from 1 to %d", f.Name, maxMaxItems)
	}
	return nil
}

// shipped is the most a decision ships of an answer with these fields:
// each string and list item at its limit, numbers and bools at 24 bytes,
// besides the names.
func shipped(fields []Field) int {
	n := 0
	for _, f := range fields {
		n += len(f.Name) + 16
		switch {
		case f.Type == "string":
			n += f.MaxLen
		case f.Type == "list" && f.Items == "int":
			n += f.MaxItems * 20
		case f.Type == "list":
			n += f.MaxItems * (f.MaxLen + 3)
		default:
			n += 24
		}
	}
	return n
}
