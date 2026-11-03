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
