package feed

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A host is within a key's hosts only as plain ASCII: "İ" lowercases to an
// ASCII "i" for Go's comparison, but net/http dials its IDNA form.
func TestHostWithin(t *testing.T) {
	hosts := []string{"abuse.ch"}
	for host, want := range map[string]bool{
		"abuse.ch": true, "ABUSE.CH": true, "threatfox-api.abuse.ch": true, "abuse.ch.": true,
		"abuse.ch.example.com": false, "evilabuse.ch": false, "": false, ".": false,
		"threatfox-api.abuse.İch": false, "abuse.ch ": false, "ab use.ch": false, "abuse.ch\x00": false,
	} {
		if got := HostWithin(host, hosts); got != want {
			t.Errorf("HostWithin(%q) = %v", host, got)
		}
	}
}

// {key} goes in the path only: in the host it would go to DNS and into the
// TLS handshake. A value in key: that is not a service's name (perhaps the
// key itself) is never quoted in the error.
func TestKeyPlacement(t *testing.T) {
	rule := &KeyRule{Header: "Auth-Key", InPath: true, Hosts: []string{"abuse.ch"}}
	for _, u := range []string{"https://{key}.abuse.ch/l", "https://x{key}.abuse.ch/l", "https://abuse.ch/l#{key}"} {
		if err := (Source{Name: "x", URL: u, Key: "abusech", Rule: rule}).Check(); err == nil {
			t.Errorf("%s passed", u)
		}
	}
	if err := (Source{Name: "x", URL: "https://abuse.ch/KEY/{key}/l", Key: "abusech", Rule: rule}).Check(); err != nil {
		t.Errorf("KEY in a path is just a word: %v", err)
	}
	err := (Source{Name: "x", URL: "https://abuse.ch/l", Key: "aB3$-sekrit key"}).Check()
	if err == nil || strings.Contains(err.Error(), "sekrit") {
		t.Errorf("a pasted key: %v", err)
	}
}

func tlsTo(srv *httptest.Server) http.RoundTripper {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	return tr
}

// The key is in no error, whatever fails; a link of the account's own
// stays on its hosts and tells no other where it came from.
func TestKeyAndLinkNotLeaked(t *testing.T) {
	var referer atomic.Value
	referer.Store("")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "lists.crowdsec.net" && strings.HasPrefix(r.URL.Path, "/away"):
			http.Redirect(w, r, "https://elsewhere.example.com/x", http.StatusFound)
		case r.Host == "lists.crowdsec.net" && strings.HasPrefix(r.URL.Path, "/hop"):
			http.Redirect(w, r, "https://other.crowdsec.net/x", http.StatusFound)
		case r.Host == "other.crowdsec.net":
			referer.Store(r.Header.Get("Referer"))
			io.WriteString(w, "192.0.2.40\n")
		default:
			http.Error(w, "nope", http.StatusForbidden)
		}
	}))
	defer srv.Close()

	// The key in the path, an error that names the URL: not with the key.
	rule := &KeyRule{InPath: true, Hosts: []string{"abuse.ch"}, Title: "abuse.ch"}
	s := New([]Source{{Name: "tf", URL: "https://threatfox-api.abuse.ch/{key}/l", Key: "abusech", Rule: rule}}, time.Hour, "", nil)
	s.client.Transport = tlsTo(srv)
	s.Secret = func(string) string { return "hunter2 two" }
	s.Refresh(context.Background())
	if e := s.Status()[0].Error; e == "" || strings.Contains(e, "hunter2") {
		t.Errorf("an error with the key: %q", e)
	}

	// A token link: redirects stay on its hosts, without a Referer.
	link := func(path string) *Set {
		x := New([]Source{{Name: "cs", URL: "https://lists.crowdsec.net/…", URLSecret: true, Hosts: []string{"crowdsec.net"}}}, time.Hour, "", nil)
		x.client.Transport = tlsTo(srv)
		x.Secret = func(name string) string {
			if name == "url:cs" {
				return "https://user:pw@lists.crowdsec.net" + path
			}
			return ""
		}
		x.Refresh(context.Background())
		return x
	}
	if e := link("/away").Status()[0].Error; !strings.Contains(e, "away from the list's own") || strings.Contains(e, "pw") {
		t.Errorf("a redirect off the list's hosts: %q", e)
	}
	if x := link("/hop"); x.Status()[0].Error != "" || referer.Load() != "" {
		t.Errorf("a redirect on its hosts: %q, Referer %q", x.Status()[0].Error, referer.Load())
	}
	// The secret link itself must be on its hosts, whatever was shown.
	x := New([]Source{{Name: "cs", URL: "https://lists.crowdsec.net/…", URLSecret: true, Hosts: []string{"crowdsec.net"}}}, time.Hour, "", nil)
	x.client.Transport = tlsTo(srv)
	x.Secret = func(string) string { return "https://user:pw@evil.example.com/x" }
	x.Refresh(context.Background())
	if e := x.Status()[0].Error; !strings.Contains(e, "must lead to crowdsec.net") || strings.Contains(e, "pw") {
		t.Errorf("a secret link elsewhere: %q", e)
	}
}

// A small list may shrink and empty (Feodo Tracker's holds a handful);
// a copy belongs to its source, so a list added again under the same name
// from elsewhere starts afresh; a reload that changes only a service's
// title or variable keeps the list as it is.
func TestSmallListsAndCopies(t *testing.T) {
	body := "192.0.2.1\n192.0.2.2\n192.0.2.3\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	src := Source{Name: "feodo", URL: "https://feodotracker.abuse.ch/l.txt"}
	s := New([]Source{src}, time.Hour, dir, nil)
	s.client.Transport = tlsTo(srv)
	s.Refresh(context.Background())
	body = "# Feodo Tracker\n# nothing listed now\n"
	s.Refresh(context.Background())
	if st := s.Status()[0]; st.Error != "" || st.Entries != 0 || len(s.Match(addr("192.0.2.1"))) != 0 {
		t.Fatalf("a small list emptied: %+v", st)
	}

	// The same name from elsewhere does not take the old copy.
	body = "192.0.2.9\n"
	s.Refresh(context.Background())
	moved := Source{Name: "feodo", URL: "https://mirror.example.com/l.txt"}
	other := New([]Source{moved}, time.Hour, dir, nil)
	if len(other.Match(addr("192.0.2.9"))) != 0 {
		t.Error("a list from elsewhere took the old copy")
	}
	s.Update([]Source{moved})
	if _, err := os.Stat(s.cachePath(src)); !os.IsNotExist(err) {
		t.Errorf("the old copy stayed: %v", err)
	}

	// Only a title or a variable changed: the list keeps what it holds.
	rule := &KeyRule{Header: "K", Hosts: []string{"example.com"}, Env: "TEMPEH_A_KEY", Title: "A"}
	keyed := Source{Name: "k", URL: "https://example.com/l", Key: "a", Rule: rule}
	k := New([]Source{keyed}, time.Hour, "", nil)
	k.client.Transport = tlsTo(srv)
	k.Secret = func(string) string { return "k1" }
	k.Refresh(context.Background())
	renamed := keyed
	renamed.Rule = &KeyRule{Header: "K", Hosts: []string{"example.com"}, Env: "TEMPEH_B_KEY", Title: "B"}
	k.Update([]Source{renamed})
	if len(k.Match(addr("192.0.2.9"))) != 1 {
		t.Error("a new title emptied the list")
	}
}
