package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// MCPServer is tempeh's own MCP server: MCP clients (claude.ai, Claude
// Code and others) read tempeh and, if Write allows, act in the safe
// direction, for people who allow them on the dashboard. tempeh is the
// OAuth authorization server for it; people sign in as on the dashboard.
// Off without Listen. Listen, URL and Hosts need a restart, the rest is
// applied on reload.
type MCPServer struct {
	// Listen is the address of the MCP listener, which serves only the MCP
	// endpoint and its OAuth endpoints: "127.0.0.1:9300", or ":9300"
	// behind the proxy that terminates TLS for it. That proxy belongs in
	// trusted_proxies, or all clients are its address (one token budget).
	Listen string `yaml:"listen"`
	// URL is the MCP endpoint as clients are given it, and what their
	// tokens are for: https://mcp.example.com/mcp. Its origin is the
	// authorization server's issuer.
	URL string `yaml:"url"`
	// DashboardURL is where people's browsers reach the dashboard, which
	// shows the consent page: by default oidc.redirect_url's base, or
	// https://<the first dashboard.hosts>/. It may stay private: only the
	// person's browser goes there.
	DashboardURL string `yaml:"dashboard_url"`
	// Hosts are further Host headers the listener answers to, besides
	// URL's host.
	Hosts []string `yaml:"hosts"`
	// Write offers the tools that act (ban, unban, forgive, attack mode, the
	// waiting room, a host's cache purged, ending a bypass): to operators
	// who tick them on the consent page.
	Write bool `yaml:"write"`
	// Propose lets operators allow a client to propose changes (a rule's
	// mode) that tempeh makes only when a person confirms them on the
	// dashboard: the person who allowed the client, or with FourEyes
	// another admin.
	Propose bool `yaml:"propose"`
	// FourEyes: a proposal is confirmed by an admin other than the person
	// who allowed the client that made it.
	FourEyes bool `yaml:"four_eyes"`
	// Clients, if set, are the only clients people may allow: client_id
	// URLs exactly, or their hosts ("claude.ai").
	Clients []string `yaml:"clients"`
	// Registration turns on dynamic client registration (RFC 7591), which
	// the MCP specification keeps only for older clients.
	Registration bool `yaml:"registration"`
	// AllowFrom, if set, are the only addresses the MCP endpoint and the
	// token endpoint answer: Anthropic's 160.79.104.0/21 for claude.ai.
	// Claude Code calls from the person's own machine.
	AllowFrom []string `yaml:"allow_from"`
	// AccessTTL is how long an access token lasts (1h); GrantTTL how long
	// a grant lasts before its person signs in again (168h); IdleTTL ends a
	// grant whose client did not renew its tokens for that long (336h).
	AccessTTL time.Duration `yaml:"access_ttl"`
	GrantTTL  time.Duration `yaml:"grant_ttl"`
	IdleTTL   time.Duration `yaml:"idle_ttl"`

	allowFrom []netip.Prefix
}

// AllowedFrom reports whether addr may use the MCP and token endpoints.
func (m *MCPServer) AllowedFrom(addr netip.Addr) bool {
	if len(m.allowFrom) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, p := range m.allowFrom {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Enabled reports whether the MCP server runs.
func (m *MCPServer) Enabled() bool { return m.Listen != "" }

func (c *Config) defaultMCPServer() {
	m := &c.Dashboard.MCP
	m.AccessTTL = time.Hour
	m.GrantTTL = 7 * 24 * time.Hour
	m.IdleTTL = 14 * 24 * time.Hour
}

// checkMCPServer checks dashboard.mcp, after the dashboard's sign-in.
func (c *Config) checkMCPServer() error {
	d := &c.Dashboard
	m := &d.MCP
	if !m.Enabled() {
		return nil
	}
	if _, _, err := net.SplitHostPort(m.Listen); err != nil {
		return fmt.Errorf("dashboard.mcp.listen %q: host:port", m.Listen)
	}
	// Who signs in decides what a client may do: without a sign-in of
	// its own, or a header naming the person, everyone who reaches the
	// dashboard would be its default user, with every role.
	if d.Auth != "oidc" && d.UserHeader == "" {
		return errors.New("dashboard.mcp needs people to sign in: dashboard.auth oidc, or dashboard.user_header naming whom the login proxy let in")
	}
	if d.Auth != "oidc" && len(d.Hosts) == 0 {
		return errors.New("dashboard.mcp needs dashboard.hosts: the names the dashboard is opened under")
	}
	if d.Listen == "" {
		return errors.New("dashboard.mcp needs dashboard.listen: people allow clients on the dashboard")
	}
	if m.Propose && !d.Actions {
		return errors.New("dashboard.mcp.propose needs dashboard.actions: people confirm proposals on the dashboard")
	}
	u, err := url.Parse(m.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" || u.Path == "/" ||
		u.Scheme != "https" && !(u.Scheme == "http" && localHost(u.Hostname())) || strings.Contains(u.Path, "..") {
		return fmt.Errorf("dashboard.mcp.url %q: the https address of the MCP endpoint, as https://mcp.example.com/mcp", m.URL)
	}
	if m.DashboardURL == "" {
		if d.Auth == "oidc" {
			m.DashboardURL = strings.TrimSuffix(d.OIDC.RedirectURL, "auth/callback")
		} else {
			m.DashboardURL = "https://" + d.Hosts[0] + "/"
		}
	}
	if !strings.HasSuffix(m.DashboardURL, "/") {
		m.DashboardURL += "/"
	}
	if u, err := url.Parse(m.DashboardURL); err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Scheme != "https" && !(u.Scheme == "http" && localHost(u.Hostname())) {
		return fmt.Errorf("dashboard.mcp.dashboard_url %q: the dashboard's https address", m.DashboardURL)
	}
	for _, h := range m.Hosts {
		if h == "" || strings.ContainsAny(h, "/:@ ") {
			return fmt.Errorf("dashboard.mcp.hosts: %q is not a host name", h)
		}
	}
	for _, s := range m.Clients {
		if s == "" || len(s) > 255 || strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("dashboard.mcp.clients: %q is not a client_id URL or a host", s)
		}
		if strings.Contains(s, "/") {
			if cu, err := url.Parse(s); err != nil || cu.Scheme != "https" || cu.Host == "" {
				return fmt.Errorf("dashboard.mcp.clients: %q is not an https client_id URL", s)
			}
		}
	}
	m.allowFrom = m.allowFrom[:0]
	for _, s := range m.AllowFrom {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return fmt.Errorf("dashboard.mcp.allow_from: %q is no address or network", s)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		m.allowFrom = append(m.allowFrom, p.Masked())
	}
	switch {
	case m.AccessTTL < 5*time.Minute || m.AccessTTL > 24*time.Hour:
		return errors.New("dashboard.mcp.access_ttl: between 5m and 24h")
	case m.GrantTTL < time.Hour || m.GrantTTL > 90*24*time.Hour:
		return errors.New("dashboard.mcp.grant_ttl: between 1h and 2160h")
	case m.IdleTTL != 0 && (m.IdleTTL < time.Hour || m.IdleTTL > 90*24*time.Hour):
		return errors.New("dashboard.mcp.idle_ttl: 0 (none), or between 1h and 2160h")
	case m.AccessTTL > m.GrantTTL:
		return errors.New("dashboard.mcp.access_ttl: at most grant_ttl")
	}
	return nil
}

// Protected lists the networks tempeh must never be steered into banning
// by an MCP client: trusted_proxies, kernel.never_escalate and
// dashboard.mcp.allow_from.
func (c *Config) Protected() []netip.Prefix {
	var out []netip.Prefix
	for _, r := range c.trusted {
		out = append(out, r.prefix)
	}
	out = append(out, c.neverEscalate...)
	return append(out, c.Dashboard.MCP.allowFrom...)
}
