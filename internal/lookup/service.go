package lookup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/intel"
	"github.com/0x3e4/tempeh/internal/netguard"
)

// ServiceFrom is the service a definition's lookup describes. Its requests
// reach public addresses only (netguard), follow no redirect, and carry the
// key only to the key's hosts.
func ServiceFrom(p *intel.Provider) Service[Answer] {
	l := p.Lookup
	return Service[Answer]{
		ID: p.ID, Title: p.Title, Cache: l.Cache, NotFound: l.NotFound, IPv4Only: l.IPv4Only,
		Transport: publicOnly(),
		Request: func(ctx context.Context, addr netip.Addr, o *Options) (*http.Request, error) {
			return request(ctx, p, addr, o)
		},
		Read: func(status int, body []byte, o *Options) (*Answer, error) {
			if status != http.StatusOK { // nothing known of the address
				z := Zero(l.Fields)
				return &z, nil
			}
			a, err := Read(l.Fields, body, o.Key)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p.ID, err)
			}
			return &a, nil
		},
		Decoded: func(a *Answer) { normalize(l.Fields, a) },
	}
}

// publicOnly is a transport that dials public addresses only, and no proxy
// (whose own address the check would refuse or wave through).
func publicOnly() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.PublicControl}
	t.DialContext = d.DialContext
	return t
}

func request(ctx context.Context, p *intel.Provider, addr netip.Addr, o *Options) (*http.Request, error) {
	l := p.Lookup
	ip := addr.Unmap().String()
	keyed := l.Key != "" && o.Key != ""
	if l.Key == "required" && o.Key == "" {
		return nil, fmt.Errorf("%s: no key: set it under service keys, or %s", p.ID, p.Key.Env)
	}
	target := strings.ReplaceAll(l.URL, "{ip}", ip)
	if strings.Contains(target, "{key}") {
		if !keyed {
			return nil, fmt.Errorf("%s: no key: set it under service keys, or %s", p.ID, p.Key.Env)
		}
		target = strings.ReplaceAll(target, "{key}", url.PathEscape(o.Key))
	}
	if o.Endpoint != "" { // tests: another scheme and host, the same path and query
		e, err := url.Parse(o.Endpoint)
		u, uerr := url.Parse(target)
		if err != nil || uerr != nil {
			return nil, errors.New("lookup: a bad endpoint")
		}
		u.Scheme, u.Host = e.Scheme, e.Host
		target = u.String()
	}
	var body *bytes.Reader
	keyInBody := false
	if l.Method == "POST" {
		m := make(map[string]string, len(l.Body))
		for k, v := range l.Body {
			switch v {
			case "{ip}":
				v = ip
			case "{key}":
				if !keyed {
					continue
				}
				v, keyInBody = o.Key, true
			}
			m[k] = v
		}
		data, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, "POST", target, body)
	} else {
		req, err = http.NewRequestWithContext(ctx, "GET", target, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: a request that does not parse", p.ID) // never the URL: it may hold the key
	}
	if keyed && o.Endpoint == "" && !p.KeyHost(req.URL.Hostname()) {
		return nil, fmt.Errorf("%s: the key goes to %s only", p.ID, strings.Join(p.Key.Hosts, ", ")) // the definition's check holds this already
	}
	req.Header.Set("User-Agent", "tempeh")
	req.Header.Set("Accept", "application/json")
	for k, v := range l.Headers {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if keyed && !keyInBody && !strings.Contains(l.URL, "{key}") && p.Key.Header != "" {
		req.Header.Set(p.Key.Header, o.Key)
	}
	return req, nil
}

// normalize puts an answer that came through JSON (from another worker,
// through Redis) back into the types its fields have: numbers as int64,
// lists as []string or []int64, and zero values for what is missing.
func normalize(fields []intel.Field, a *Answer) {
	if a.Values == nil {
		a.Values = map[string]any{}
	}
	for _, f := range fields {
		v, ok := a.Values[f.Name]
		var out any
		switch f.Type {
		case "bool":
			out, ok = v.(bool)
		case "int", "count":
			x, isNum := v.(float64)
			out, ok = int64(x), isNum && x == float64(int64(x))
		case "float":
			out, ok = v.(float64)
		case "string":
			s, isStr := v.(string)
			out, ok = clean(s, f.MaxLen, ""), isStr
		case "list":
			l, isList := v.([]any)
			ok = isList
			if f.Items == "int" {
				xs := []int64{}
				for _, e := range l {
					if x, isNum := e.(float64); isNum && len(xs) < f.MaxItems {
						xs = append(xs, int64(x))
					}
				}
				out = xs
			} else {
				xs := []string{}
				for _, e := range l {
					if s, isStr := e.(string); isStr && len(xs) < f.MaxItems {
						xs = append(xs, clean(s, f.MaxLen, ""))
					}
				}
				out = xs
			}
		}
		if !ok {
			out = zeroOf(f)
		}
		a.Values[f.Name] = out
	}
	for k := range a.Values {
		known := false
		for _, f := range fields {
			known = known || f.Name == k
		}
		if !known {
			delete(a.Values, k) // only what the definition names
		}
	}
}
