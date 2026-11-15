package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestServerAddress(t *testing.T) {
	for in, want := range map[string]string{
		"http://App-A:8080/v2?x=1":   "http://app-a:8080",
		"https://10.0.0.5":           "https://10.0.0.5:443",
		"http://user:pw@app":         "http://app:80",
		"http://[2001:db8::1]:8443/": "http://[2001:db8::1]:8443",
		" https://shop.example.com ": "https://shop.example.com:443",
	} {
		if got, err := ServerAddress(in); err != nil || got != want {
			t.Errorf("ServerAddress(%q) = %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "app:8080", "ftp://app", "http://"} {
		if _, err := ServerAddress(bad); err == nil {
			t.Errorf("ServerAddress(%q) accepted", bad)
		}
	}
}

// Held addresses survive a restart; one whose time is up holds nothing.
func TestServers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "servers.json")
	s, _ := NewServers(file)
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	s.Set(ServerState{Address: "http://a:80", State: ServerDrain, Since: now})
	s.Set(ServerState{Address: "http://b:80", State: ServerMaintenance, Since: now, Until: now.Add(time.Hour)})
	again, _ := NewServers(file)
	again.now = s.now
	if e, ok := again.State("http://a:80"); !ok || e.State != ServerDrain || len(again.List()) != 2 {
		t.Fatalf("after a restart: %+v %v %d", e, ok, len(again.List()))
	}
	now = now.Add(2 * time.Hour)
	if _, ok := again.State("http://b:80"); ok || len(again.List()) != 1 {
		t.Error("held past its end")
	}
	if ok, _ := again.Ready("http://a:80"); !ok {
		t.Error("ready")
	}
	if _, ok := (*Servers)(nil).State("http://a:80"); ok {
		t.Error("a nil Servers holds something")
	}
}
