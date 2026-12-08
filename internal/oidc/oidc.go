// Package oidc signs people in to the dashboard with an OpenID Connect
// provider (Authentik, Keycloak, Entra ID, Google, ...): the authorization
// code flow with PKCE, and the ID token checked against the provider's
// published keys. It needs nothing but the standard library.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/tlslink"
)

// Config is what the provider was registered with.
type Config struct {
	Issuer       string   // exactly as the provider names itself
	ClientID     string   // the client registered for tempeh
	ClientSecret string   // "" for a public client (PKCE alone)
	RedirectURL  string   // .../auth/callback, registered with the provider
	Scopes       []string // openid is added if missing
	UserClaim    string   // the claim that names the person; "" tries preferred_username, email, sub
	GroupsClaim  string   // the claim that lists their groups; "" is "groups"
}

// Identity is who signed in.
type Identity struct {
	Subject string   // sub: the provider's id for them
	User    string   // what the audit log calls them
	Email   string   // "" if the token has none
	Groups  []string // from the groups claim
}

// Provider talks to one OpenID Connect provider. Its discovery document
// and keys are fetched when first needed and kept for an hour; an ID
// token signed with a key it does not know makes it fetch the keys again,
// at most once a minute.
type Provider struct {
	cfg    Config
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	meta    *metadata
	metaAt  time.Time
	keys    map[string]publicKey // by kid
	keysAt  time.Time
	keysTry time.Time
}

type metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

const (
	cacheFor   = time.Hour
	refetchGap = time.Minute
	maxBody    = 1 << 20
	clockSkew  = time.Minute
)

// New returns a provider for cfg. client may be nil.
func New(cfg Config, client *http.Client) *Provider {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, Transport: tlslink.Transport(tlslink.OIDC, nil)}
	}
	if !slices.Contains(cfg.Scopes, "openid") {
		cfg.Scopes = append([]string{"openid"}, cfg.Scopes...)
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	return &Provider{cfg: cfg, client: client, now: time.Now}
}

// Host is the provider's host name as the issuer names it (id.example.com),
// for the sign-in page to say where it sends people; "" for an issuer that
// is no URL.
func (p *Provider) Host() string {
	u, err := url.Parse(p.cfg.Issuer)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Start is what a sign-in needs to remember until the provider sends the
// person back: the state that ties the answer to this browser, the nonce
// the ID token must carry and the PKCE verifier.
type Start struct {
	State, Nonce, Verifier string
}

// NewStart makes the random values of a sign-in.
func NewStart() Start {
	return Start{State: random(), Nonce: random(), Verifier: random() + random()}
}

// AuthURL is where to send the browser to sign in; hint, when not "", is
// the email or user name the person gave, for the provider to fill in.
func (p *Provider) AuthURL(ctx context.Context, s Start, hint string) (string, error) {
	m, err := p.metadata(ctx)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(s.Verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.cfg.RedirectURL},
		"scope":                 {strings.Join(p.cfg.Scopes, " ")},
		"state":                 {s.State},
		"nonce":                 {s.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	if hint != "" {
		q.Set("login_hint", hint)
	}
	sep := "?"
	if strings.Contains(m.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return m.AuthorizationEndpoint + sep + q.Encode(), nil
}

// Exchange trades the code the provider sent the browser back with for an
// ID token, checks it and returns who signed in.
func (p *Provider) Exchange(ctx context.Context, code string, s Start) (Identity, error) {
	m, err := p.metadata(ctx)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.cfg.RedirectURL},
		"code_verifier": {s.Verifier},
	}
	if p.cfg.ClientSecret == "" {
		form.Set("client_id", p.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.cfg.ClientSecret != "" {
		// client_secret_basic: both form-encoded first (RFC 6749 2.3.1).
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("token endpoint: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return Identity{}, fmt.Errorf("token endpoint: %w", err)
	}
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &tok)
	if resp.StatusCode != http.StatusOK || tok.IDToken == "" {
		return Identity{}, fmt.Errorf("token endpoint: HTTP %d %s %s", resp.StatusCode, clip(tok.Error), clip(tok.Desc))
	}
	claims, err := p.verify(ctx, tok.IDToken)
	if err != nil {
		return Identity{}, err
	}
	return p.identity(claims, m.Issuer, s.Nonce)
}

// identity checks the claims of a verified ID token (OpenID Connect Core
// 3.1.3.7) and reads who it names.
func (p *Provider) identity(c map[string]any, issuer, nonce string) (Identity, error) {
	now := p.now()
	if iss, _ := c["iss"].(string); iss != issuer {
		return Identity{}, fmt.Errorf("id token: issuer %q, not %q", clip(iss), issuer)
	}
	var aud []string
	switch v := c["aud"].(type) {
	case string:
		aud = []string{v}
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok {
				aud = append(aud, s)
			}
		}
	}
	if !slices.Contains(aud, p.cfg.ClientID) {
		return Identity{}, errors.New("id token: not issued to this client (aud)")
	}
	if azp, ok := c["azp"].(string); (len(aud) > 1 || ok) && azp != p.cfg.ClientID {
		return Identity{}, errors.New("id token: issued for another party (azp)")
	}
	exp, ok := c["exp"].(float64)
	if !ok || now.After(time.Unix(int64(exp), 0).Add(clockSkew)) {
		return Identity{}, errors.New("id token: expired")
	}
	if iat, ok := c["iat"].(float64); ok && time.Unix(int64(iat), 0).After(now.Add(clockSkew)) {
		return Identity{}, errors.New("id token: issued in the future (is the clock right?)")
	}
	if n, _ := c["nonce"].(string); n == "" || n != nonce {
		return Identity{}, errors.New("id token: not for this sign-in (nonce)")
	}
	id := Identity{}
	id.Subject, _ = c["sub"].(string)
	if id.Subject == "" {
		return Identity{}, errors.New("id token: no subject")
	}
	if verified, ok := c["email_verified"].(bool); !ok || verified {
		id.Email, _ = c["email"].(string)
	}
	claims := []string{"preferred_username", "email", "sub"}
	if p.cfg.UserClaim != "" {
		claims = []string{p.cfg.UserClaim, "sub"}
	}
	for _, name := range claims {
		if s, _ := c[name].(string); s != "" && (name != "email" || id.Email != "") {
			id.User = s
			break
		}
	}
	switch v := c[p.cfg.GroupsClaim].(type) {
	case string:
		id.Groups = []string{v}
	case []any:
		for _, g := range v {
			if s, ok := g.(string); ok && s != "" {
				id.Groups = append(id.Groups, s)
			}
		}
	}
	return id, nil
}

// metadata returns the provider's discovery document.
func (p *Provider) metadata(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	m, at := p.meta, p.metaAt
	p.mu.Unlock()
	if m != nil && p.now().Sub(at) < cacheFor {
		return m, nil
	}
	var fresh metadata
	err := p.getJSON(ctx, strings.TrimSuffix(p.cfg.Issuer, "/")+"/.well-known/openid-configuration", &fresh)
	switch {
	case err != nil && m != nil:
		return m, nil // the last one we had serves until the provider answers again
	case err != nil:
		return nil, fmt.Errorf("discovery: %w", err)
	case fresh.Issuer != p.cfg.Issuer:
		return nil, fmt.Errorf("discovery: the provider calls itself %q, not %q (dashboard.oidc.issuer must match exactly)", clip(fresh.Issuer), p.cfg.Issuer)
	case !secureURL(fresh.AuthorizationEndpoint) || !secureURL(fresh.TokenEndpoint) || !secureURL(fresh.JWKSURI):
		return nil, errors.New("discovery: the authorization, token and keys endpoints must be https (or http on localhost)")
	}
	p.mu.Lock()
	p.meta, p.metaAt = &fresh, p.now()
	p.mu.Unlock()
	return &fresh, nil
}

func (p *Provider) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(v)
}

// secureURL accepts https, and http only to the machine itself (a
// provider in a test or on the same host).
func secureURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	h := u.Hostname()
	return u.Scheme == "https" || u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
