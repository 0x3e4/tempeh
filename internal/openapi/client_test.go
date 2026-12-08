package openapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/netguard"
)

// A document from a URL elsewhere is never fetched from the cloud's
// instance metadata, nor by a redirect there or to another scheme; an
// internal docs server on the same host still serves it.
func TestSpecClientGuarded(t *testing.T) {
	c := specClient()
	_, err := c.Get("http://169.254.169.254/latest/meta-data/")
	var refused *netguard.RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("metadata: %v", err)
	}
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/", http.StatusFound)
		case "/file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		default:
			w.Write([]byte("{}"))
		}
	}))
	defer local.Close()
	resp, err := c.Get(local.URL + "/openapi.json")
	if err != nil {
		t.Fatalf("loopback: %v", err)
	}
	resp.Body.Close()
	if _, err := c.Get(local.URL + "/meta"); !errors.As(err, &refused) {
		t.Errorf("redirect to metadata: %v", err)
	}
	if _, err := c.Get(local.URL + "/file"); err == nil || !strings.Contains(err.Error(), "file URL") {
		t.Errorf("redirect to file: %v", err)
	}
}
