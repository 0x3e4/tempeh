package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The dashboard's page carries the preview a chat app shows, with the
// image at an absolute address, and the icons a bookmark takes.
func TestDashboardPreview(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	get := func(path, proto string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	_, body := get("/", "")
	for _, want := range []string{`<meta property="og:title" content="Tempeh dashboard">`,
		`<meta property="og:image" content="http://` + host + `/icon-512.png">`, `<meta name="twitter:card" content="summary">`,
		`<link rel="apple-touch-icon" href="apple-touch-icon.png">`, `<link rel="icon" href="favicon.ico"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("no %s in the page", want)
		}
	}
	if strings.Contains(body, "<!--preview-->") {
		t.Fatal("the marker was left in the page")
	}
	if _, body := get("/", "https"); !strings.Contains(body, `content="https://`+host+`/icon-512.png"`) {
		t.Fatal("behind a proxy that says https, the image is not https")
	}
	for path, typ := range map[string]string{"/favicon.ico": "image/", "/apple-touch-icon.png": "image/png", "/icon-512.png": "image/png"} {
		if resp, b := get(path, ""); resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), typ) || len(b) < 100 {
			t.Errorf("%s: %d %s %d bytes", path, resp.StatusCode, resp.Header.Get("Content-Type"), len(b))
		}
	}
}
