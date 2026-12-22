package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// checkDashboardAuth takes the dashboard's sign-in settings from the
// environment and checks them.
func (c *Config) checkDashboardAuth() error {
	d := &c.Dashboard
	for env, v := range map[string]*string{
		"TEMPEH_DASHBOARD_AUTH":          &d.Auth,
		"TEMPEH_DASHBOARD_GROUPS_HEADER": &d.GroupsHeader,
		"TEMPEH_OIDC_ISSUER":             &d.OIDC.Issuer,
		"TEMPEH_OIDC_CLIENT_ID":          &d.OIDC.ClientID,
		"TEMPEH_OIDC_CLIENT_SECRET":      &d.OIDC.ClientSecret,
	} {
		if s := os.Getenv(env); s != "" {
			*v = s
		}
	}
	if h := d.GroupsHeader; h != "" && !validHeaderName(h) {
		return fmt.Errorf("dashboard.groups_header %q is not a header name", h)
	}
	for role, names := range map[string][]string{"admin": d.Roles.Admin, "operator": d.Roles.Operator, "viewer": d.Roles.Viewer} {
		for _, n := range names {
			if strings.TrimSpace(n) == "" || len(n) > 256 || strings.ContainsFunc(n, unicode.IsControl) {
				return fmt.Errorf("dashboard.roles.%s: %q is not a group, user or address", role, n)
			}
			if k, name := RoleEntry(n); k != "" && name == "" {
				return fmt.Errorf("dashboard.roles.%s: %q names no %s", role, n, k)
			}
		}
	}
	switch d.Auth {
	case "proxy":
		return nil
	case "oidc":
	default:
		return fmt.Errorf("dashboard.auth %q: proxy or oidc", d.Auth)
	}

	o := &d.OIDC
	if len(d.Hosts) == 0 {
		return errors.New("dashboard.auth oidc needs dashboard.hosts: the names the dashboard is opened under")
	}
	if u, err := url.Parse(o.Issuer); err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && localHost(u.Hostname())) {
		return fmt.Errorf("dashboard.oidc.issuer %q: the provider's https address", o.Issuer)
	}
	if o.ClientID == "" {
		return errors.New("dashboard.oidc.client_id: the client registered for tempeh")
	}
	if o.ClientSecret == "" && o.ClientSecretFile != "" {
		b, err := os.ReadFile(o.ClientSecretFile)
		if err != nil {
			return fmt.Errorf("dashboard.oidc.client_secret_file: %w", err)
		}
		o.ClientSecret = strings.TrimSpace(string(b))
	}
	if o.RedirectURL == "" {
		o.RedirectURL = "https://" + d.Hosts[0] + "/auth/callback"
	}
	if u, err := url.Parse(o.RedirectURL); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" ||
		!strings.HasSuffix(u.Path, "/auth/callback") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("dashboard.oidc.redirect_url %q: an address ending in /auth/callback", o.RedirectURL)
	}
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"openid", "profile", "email"}
	}
	if o.Session < 5*time.Minute || o.Session > 7*24*time.Hour {
		return errors.New("dashboard.oidc.session: between 5m and 168h")
	}
	return nil
}

// DashboardProof is how the login proxy in front of the dashboard shows
// that a request came through it: it sets Header to a secret. The listener
// alone does not say so: behind a login proxy the dashboard takes its
// headers' word, and without roles everyone is an admin, also a container
// on the same network that never saw the proxy.
type DashboardProof struct {
	Header string `yaml:"header"` // default X-Dashboard-Proof
	// SecretFile holds the secret, or two, one a line: the one in use and
	// the next, while the proxy is changed over to it. Empty: no proof.
	SecretFile string   `yaml:"secret_file"`
	Secrets    []string `yaml:"-"` // from secret_file
}

// loadDashboardProof checks dashboard.proxy_proof and reads its secrets.
func (c *Config) loadDashboardProof() error {
	d := &c.Dashboard
	p := &d.ProxyProof
	switch {
	case p.SecretFile == "" && p.Header == "":
		return nil
	case p.SecretFile == "":
		return errors.New("dashboard.proxy_proof: secret_file is missing")
	case d.Auth != "proxy":
		return errors.New("dashboard.proxy_proof is for a login proxy (auth: proxy); with auth: oidc tempeh signs people in itself, so leave it out")
	case p.Header == "":
		p.Header = "X-Dashboard-Proof"
	}
	h, err := c.proofHeader(p.Header, "X-Dashboard-Proof")
	if err != nil {
		return fmt.Errorf("dashboard.proxy_proof.header: %w", err)
	}
	if strings.EqualFold(h, d.UserHeader) || strings.EqualFold(h, d.GroupsHeader) {
		return fmt.Errorf("dashboard.proxy_proof.header: %s names the user or the groups already", p.Header)
	}
	for name, e := range c.ProxyProof {
		// The edge takes its own proofs off before the upstream, and with
		// them the dashboard's where it goes through the edge.
		if strings.EqualFold(h, strings.TrimSpace(e.Header)) || strings.EqualFold(h, strings.TrimSpace(e.ClientHeader)) {
			return fmt.Errorf("dashboard.proxy_proof.header: %s is proxy_proof.%s's already; name another", p.Header, name)
		}
	}
	if p.Secrets, err = proofSecrets(p.SecretFile); err != nil {
		return fmt.Errorf("dashboard.proxy_proof.secret_file: %w", err)
	}
	p.Header = h // redacted by the edge (SetLimits), on a reload too
	return nil
}

func localHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }
