package config

import (
	"os"
	"path/filepath"
	"testing"
)

// The header naming the dashboard's user and the default user come from
// tempeh.yaml or, for compose files that keep it unchanged, the environment.
func TestDashboardUserFromEnv(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tempeh.yaml")
	os.WriteFile(file, []byte("dashboard: {user_header: X-authentik-username}\n"), 0o644)
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if c.Dashboard.UserHeader != "X-authentik-username" || c.Dashboard.DefaultUser != "dashboard" {
		t.Fatalf("from the file: %q %q", c.Dashboard.UserHeader, c.Dashboard.DefaultUser)
	}
	t.Setenv("TEMPEH_DASHBOARD_USER_HEADER", "X-Forwarded-User")
	t.Setenv("TEMPEH_DASHBOARD_DEFAULT_USER", "ops")
	if c, err = Load(file); err != nil || c.Dashboard.UserHeader != "X-Forwarded-User" || c.Dashboard.DefaultUser != "ops" {
		t.Fatalf("from the environment: %v %+v", err, c.Dashboard)
	}
	t.Setenv("TEMPEH_DASHBOARD_USER_HEADER", "X-User: evil")
	if _, err := Load(file); err == nil {
		t.Fatal("a header name with a colon and a space")
	}
}

// The dashboard's docs link: tempeh's README unless set, the address in
// TEMPEH_DASHBOARD_DOCS_URL over the file, and only http or https.
func TestDashboardDocsURL(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tempeh.yaml")
	os.WriteFile(file, []byte("dashboard: {listen: \":9100\"}\n"), 0o644)
	if c, err := Load(file); err != nil || c.Dashboard.DocsURL != "https://github.com/0x3e4/tempeh#readme" {
		t.Fatalf("default: %v %+v", err, c)
	}
	t.Setenv("TEMPEH_DASHBOARD_DOCS_URL", "https://docs.example.com/")
	if c, _ := Load(file); c.Dashboard.DocsURL != "https://docs.example.com/" {
		t.Fatalf("from the environment: %q", c.Dashboard.DocsURL)
	}
	t.Setenv("TEMPEH_DASHBOARD_DOCS_URL", "javascript:alert(1)")
	if _, err := Load(file); err == nil {
		t.Fatal("a javascript: link")
	}
	t.Setenv("TEMPEH_DASHBOARD_DOCS_URL", "")
	os.WriteFile(file, []byte("dashboard: {docs_url: \"\"}\n"), 0o644)
	if c, err := Load(file); err != nil || c.Dashboard.DocsURL != "" {
		t.Fatalf("hidden: %v", err)
	}
}
