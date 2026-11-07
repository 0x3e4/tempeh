package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDashboardOIDC(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "tempeh.yaml")
	secret := filepath.Join(dir, "oidc.secret")
	os.WriteFile(secret, []byte("s3cret\n"), 0o600)
	os.WriteFile(file, []byte(`dashboard:
  hosts: [tempeh.example.com]
  auth: oidc
  roles: {admin: [tempeh-admins], operator: [soc]}
  oidc:
    issuer: https://id.example.com/application/o/tempeh/
    client_id: tempeh
    client_secret_file: `+secret+"\n"), 0o644)
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	o := c.Dashboard.OIDC
	if o.ClientSecret != "s3cret" || o.RedirectURL != "https://tempeh.example.com/auth/callback" || o.Session != 8*time.Hour ||
		strings.Join(o.Scopes, " ") != "openid profile email" || c.Dashboard.Roles.Empty() {
		t.Fatalf("defaults: %+v", o)
	}
	t.Setenv("TEMPEH_OIDC_CLIENT_SECRET", "from-env")
	t.Setenv("TEMPEH_OIDC_ISSUER", "https://login.example.com/realms/ops")
	if c, err := Load(file); err != nil || c.Dashboard.OIDC.ClientSecret != "from-env" || c.Dashboard.OIDC.Issuer != "https://login.example.com/realms/ops" {
		t.Fatalf("from the environment: %v %+v", err, c.Dashboard.OIDC)
	}

	for name, yaml := range map[string]string{
		"unknown mode":      "dashboard: {auth: basic}\n",
		"oidc, no hosts":    "dashboard: {auth: oidc, oidc: {issuer: \"https://id.example.com/\", client_id: t}}\n",
		"http issuer":       "dashboard: {hosts: [d.example.com], auth: oidc, oidc: {issuer: \"http://id.example.com/\", client_id: t}}\n",
		"no client":         "dashboard: {hosts: [d.example.com], auth: oidc, oidc: {issuer: \"https://id.example.com/\"}}\n",
		"redirect path":     "dashboard: {hosts: [d.example.com], auth: oidc, oidc: {issuer: \"https://id.example.com/\", client_id: t, redirect_url: \"https://d.example.com/callback\"}}\n",
		"session too long":  "dashboard: {hosts: [d.example.com], auth: oidc, oidc: {issuer: \"https://id.example.com/\", client_id: t, session: 720h}}\n",
		"empty role entry":  "dashboard: {roles: {admin: [\"\"]}}\n",
		"groups header bad": "dashboard: {groups_header: \"X-Groups: x\"}\n",
	} {
		t.Setenv("TEMPEH_OIDC_ISSUER", "")
		t.Setenv("TEMPEH_OIDC_CLIENT_SECRET", "")
		os.WriteFile(file, []byte(yaml), 0o644)
		if _, err := Load(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A login proxy's groups header, from the environment too.
	os.WriteFile(file, []byte("dashboard: {roles: {operator: [soc]}}\n"), 0o644)
	t.Setenv("TEMPEH_DASHBOARD_GROUPS_HEADER", "X-authentik-groups")
	if c, err := Load(file); err != nil || c.Dashboard.Auth != "proxy" || c.Dashboard.GroupsHeader != "X-authentik-groups" {
		t.Fatalf("proxy: %v %+v", err, c.Dashboard)
	}
}
