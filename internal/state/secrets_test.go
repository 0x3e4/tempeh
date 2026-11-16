package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.json")
	var seen map[string]string
	s, err := NewSecrets(path, func(v map[string]string) { seen = v })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(SecretAppriseURLs, "ntfy://ntfy.example.com/alerts\ndiscord://id/token", "alice"); err != nil {
		t.Fatal(err)
	}
	if got := s.Values()[SecretAppriseURLs]; !strings.Contains(got, "discord://id/token") || seen[SecretAppriseURLs] != got {
		t.Fatalf("set: %q, hook saw %v", got, seen)
	}
	// Readable by tempeh alone.
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", st.Mode().Perm(), err)
	}
	// Another start finds them; a name not a secret's is not taken.
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), "{", `{"admin.token": {"value": "x", "set": "2026-01-01T00:00:00Z"},`, 1)), 0o600)
	again, err := NewSecrets(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := again.Values(); len(v) != 1 || v[SecretAppriseURLs] == "" {
		t.Fatalf("loaded: %v", v)
	}
	// An empty value takes it out.
	if err := s.Set(SecretAppriseURLs, "", "alice"); err != nil || len(s.Values()) != 0 || len(seen) != 0 {
		t.Fatalf("cleared: %v %v, hook %v", err, s.Values(), seen)
	}
	var none *Secrets
	if len(none.Values()) != 0 {
		t.Error("a nil Secrets has values")
	}
}
