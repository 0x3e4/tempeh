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

func localHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }
