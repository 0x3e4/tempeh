package privacypass

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/netguard"
)

// DirectoryPaths are where an issuer lists its keys: RFC 9578's path, then
// the one Apple's documentation named.
var DirectoryPaths = []string{"/.well-known/private-token-issuer-directory", "/.well-known/token-issuer-directory"}

// Issuers keeps the keys of the issuers whose tokens an origin takes,
// fetched from their directories when first needed and again every
// refresh. Until an issuer's keys are in, it is not offered.
type Issuers struct {
	names   []string
	refresh time.Duration
	// Fetch reads a URL (tests replace it).
	Fetch func(ctx context.Context, url string) ([]byte, error)
	log   *slog.Logger
	now   func() time.Time

	mu    sync.Mutex
	state map[string]*issuer
}

type issuer struct {
	keys    []*Key // in the directory's order; those not valid yet are kept for verifying
	offer   *Key   // the first key valid now: the one challenges name
	next    time.Time
	loading bool
	err     string
}

// NewIssuers takes the tokens of the issuers named (their server names).
func NewIssuers(names []string, refresh time.Duration, log *slog.Logger) *Issuers {
	client := issuerClient()
	is := &Issuers{names: names, refresh: refresh, log: log, now: time.Now, state: map[string]*issuer{}}
	is.Fetch = func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/private-token-issuer-directory, application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	for _, n := range names {
		is.state[n] = &issuer{}
	}
	return is
}

// issuerClient reads issuer directories: public addresses only (an issuer
// is a server on the internet, never tempeh's own host, the network it
// stands in or the cloud's metadata), over https, a redirect included.
func issuerClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil // through a proxy, the guard would judge the proxy's address, not the issuer's
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.PublicControl}
	t.DialContext = d.DialContext
	return &http.Client{Timeout: 15 * time.Second, Transport: t, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("a redirect to a %s URL, not https", req.URL.Scheme)
		}
		return nil
	}}
}

// Offer is an issuer a challenge can name, with the key it names.
type Offer struct {
	Issuer string
	Key    *Key
}

// Offers returns the issuers whose keys are in, and asks for those whose
// keys are due. It never waits for a fetch.
func (is *Issuers) Offers() []Offer {
	if is == nil {
		return nil
	}
	now := is.now()
	is.mu.Lock()
	defer is.mu.Unlock()
	var out []Offer
	for _, n := range is.names {
		st := is.state[n]
		if !st.loading && !now.Before(st.next) {
			st.loading = true
			go is.load(n)
		}
		if st.offer != nil {
			out = append(out, Offer{Issuer: n, Key: st.offer})
		}
	}
	return out
}

// Keys returns every key of an issuer, to verify a token with.
func (is *Issuers) Keys(name string) []*Key {
	if is == nil {
		return nil
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	if st := is.state[name]; st != nil {
		return st.keys
	}
	return nil
}

// Names are the issuers configured.
func (is *Issuers) Names() []string {
	if is == nil {
		return nil
	}
	return is.names
}

func (is *Issuers) load(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	keys, offer, err := is.fetch(ctx, name)
	now := is.now()
	is.mu.Lock()
	defer is.mu.Unlock()
	st := is.state[name]
	st.loading = false
	if err != nil {
		st.next = now.Add(min(time.Minute, is.refresh))
		if err.Error() != st.err {
			st.err = err.Error()
			is.log.Warn("privacy pass: the issuer's keys could not be read; its tokens are not offered", "issuer", name, "err", err)
		}
		return
	}
	if st.offer == nil || st.offer.ID != offer.ID {
		is.log.Info("privacy pass: issuer keys loaded", "issuer", name, "keys", len(keys))
	}
	st.keys, st.offer, st.err, st.next = keys, offer, "", now.Add(is.refresh)
}

// directory is an issuer directory (RFC 9578, 4).
type directory struct {
	TokenKeys []struct {
		TokenType int    `json:"token-type"`
		TokenKey  string `json:"token-key"`
		NotBefore int64  `json:"not-before"`
	} `json:"token-keys"`
}

func (is *Issuers) fetch(ctx context.Context, name string) ([]*Key, *Key, error) {
	var lastErr error
	for _, p := range DirectoryPaths {
		data, err := is.Fetch(ctx, "https://"+name+p)
		if err != nil {
			lastErr = err
			continue
		}
		keys, offer, err := ParseDirectory(data, is.now())
		if err != nil {
			lastErr = err
			continue
		}
		return keys, offer, nil
	}
	return nil, nil, lastErr
}

// ParseDirectory reads an issuer directory: its type 0x0002 keys, and the
// first of them valid at now, the one to offer.
func ParseDirectory(data []byte, now time.Time) ([]*Key, *Key, error) {
	var d directory
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, nil, fmt.Errorf("directory: %w", err)
	}
	var keys []*Key
	var offer *Key
	for _, tk := range d.TokenKeys {
		if tk.TokenType != TypeBlindRSA || len(keys) >= 16 {
			continue
		}
		spki, err := Decode(tk.TokenKey)
		if err != nil {
			continue
		}
		k, err := ParseKey(spki)
		if err != nil {
			continue
		}
		keys = append(keys, k)
		if offer == nil && (tk.NotBefore == 0 || tk.NotBefore <= now.Unix()) {
			offer = k
		}
	}
	if offer == nil {
		return nil, nil, errors.New("directory: no type 2 (Blind RSA) key valid now")
	}
	return keys, offer, nil
}
