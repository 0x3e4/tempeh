package config

import (
	"strings"
	"testing"
)

func TestRoleEntry(t *testing.T) {
	for in, want := range map[string][2]string{
		"group:ops":              {"group", "ops"},
		" Group : ops ":          {"group", "ops"},
		"email:boss@example.com": {"email", "boss@example.com"},
		"user:a:b":               {"user", "a:b"},
		"sub:AbC":                {"sub", "AbC"},
		"ops":                    {"", "ops"},
		"team:ops":               {"", "team:ops"}, // no kind tempeh knows: a name with a colon
	} {
		if k, n := RoleEntry(in); k != want[0] || n != want[1] {
			t.Errorf("%q: %q %q, want %q", in, k, n, want)
		}
	}
}

// Entries without a kind are warned about, one line per role; a kind
// without a name is refused.
func TestRoleWarnings(t *testing.T) {
	c, err := loadYAML(t, "dashboard: {roles: {admin: [group:admins, boss@example.com, ops], operator: [user:carol], viewer: [staff]}}\n")
	if err != nil {
		t.Fatal(err)
	}
	w := c.RoleWarnings()
	if len(w) != 2 || !strings.HasPrefix(w[0], "dashboard.roles.admin: \"boss@example.com\", \"ops\" ") ||
		!strings.HasPrefix(w[1], "dashboard.roles.viewer: \"staff\" ") {
		t.Fatalf("%q", w)
	}
	c, _ = loadYAML(t, "dashboard: {roles: {admin: [group:admins, user:root]}}\n")
	if w := c.RoleWarnings(); len(w) != 0 {
		t.Fatalf("typed entries warned about: %q", w)
	}
	// A word before a colon that is no kind; email: and sub: behind a login proxy.
	c, _ = loadYAML(t, "dashboard: {roles: {admin: [groups:admins, email:boss@example.com, sub:u-1]}}\n")
	if w := c.RoleWarnings(); len(w) != 2 || !strings.Contains(w[0], `"groups:admins" (no kind "groups")`) ||
		!strings.HasPrefix(w[1], `dashboard.roles.admin: "email:boss@example.com", "sub:u-1" name nobody behind a login proxy`) {
		t.Fatalf("%q", w)
	}
	if _, err := loadYAML(t, "dashboard: {roles: {admin: [\"group: \"]}}\n"); err == nil || !strings.Contains(err.Error(), "names no group") {
		t.Fatalf("a kind without a name: %v", err)
	}
}
