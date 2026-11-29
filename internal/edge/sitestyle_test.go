package edge

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/sitestyle"
)

func TestSiteLookOnPages(t *testing.T) {
	h := newHarness(t, "pages: {errors: [503], from_site: [colors, name]}\n")
	front, _ := url.Parse(h.front.URL)
	host := front.Hostname()
	st := sitestyle.New(h.srv.SiteGet, "", nil)
	h.srv.SetSites(st)
	// The harness names no hosts: this one as tempeh.yaml would.
	st.Configure(h.srv.limits.Load().pages, []string{host})
	got, err := st.Refresh(context.Background(), host)
	if err != nil || got.Site == nil {
		t.Fatalf("read: %+v %v", got, err)
	}
	if got.Site.Name != "The Upstream Shop" || got.Site.Light.Background != "#fdfcf7" || got.Site.Light.Accent != "#0b5394" {
		t.Errorf("read %+v", got.Site)
	}
	if _, ok := h.fetched.Load(host + ":" + front.Port()); !ok {
		if _, ok := h.fetched.Load(host); !ok {
			t.Error("the upstream was not asked under the host's name")
		}
	}
	_, body := h.fetch("GET", "/status/503", "navigate")
	for _, want := range []string{"--bg: #fdfcf7;", "--ink: #1c1c1c;", "--accent: #0b5394;", "The Upstream Shop"} {
		if !strings.Contains(body, want) {
			t.Errorf("error page lacks %q", want)
		}
	}
	// What a visitor's request carried never reaches the upstream for it.
	if h.lastHdr.Get("User-Agent") == "tempeh site-style" {
		t.Error("the read counted as a visitor's request")
	}
}

func TestCutBody(t *testing.T) {
	page := []byte("<html><head><title>x</title>" + strings.Repeat("<p>filler</p>", 200_000))
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(page)
	w.Close()
	// Larger than max once inflated: cut, not refused.
	out, err := cutBody(bytes.NewReader(gz.Bytes()), "gzip", 1<<20)
	if err != nil || len(out) != 1<<20 || !bytes.HasPrefix(out, []byte("<html><head>")) {
		t.Fatalf("gzip: %d %v", len(out), err)
	}
	// Cut on the wire: what came is kept.
	out, err = cutBody(bytes.NewReader(gz.Bytes()[:len(gz.Bytes())/2]), "gzip", 4<<20)
	if err != nil || !bytes.HasPrefix(out, []byte("<html><head>")) {
		t.Fatalf("cut gzip: %d %v", len(out), err)
	}
	if out, err := cutBody(bytes.NewReader(page), "", 100); err != nil || len(out) != 100 {
		t.Errorf("plain: %d %v", len(out), err)
	}
	if _, err := cutBody(bytes.NewReader(page), "br", 100); err == nil {
		t.Error("br read")
	}
	if _, err := cutBody(bytes.NewReader(page), "gzip", 100); err == nil {
		t.Error("not gzip read")
	}
}
