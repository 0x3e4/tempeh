package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/sitestyle"
)

func TestPagesFromSite(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, body := c.do("POST", "/api/pages", `{"host":"shop.example.com","settings":{"from_site":["colors","name"]}}`, nil); code != 200 {
		t.Fatalf("save: %d %s", code, body)
	}
	fileHas(t, path, "      from_site:\n        - colors\n        - name\n")
	for _, body := range []string{`{"settings":{"from_site":["colours"]}}`, `{"settings":{"from_site":"colors"}}`, `{"settings":{"from_site":["logo","logo"]}}`} {
		if code, _ := c.do("POST", "/api/pages", body, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, code)
		}
	}
	// Without a store of looks, or for a host that takes nothing, no read.
	if code, _ := c.do("POST", "/api/pages/site?host=blog.example.com", "", nil); code != http.StatusConflict {
		t.Errorf("no store: %d", code)
	}
	get := func(_ context.Context, host, target, _ string, _ int64) (*sitestyle.Response, error) {
		if target != "/" {
			return &sitestyle.Response{Status: 404}, nil
		}
		return &sitestyle.Response{Status: 200, Type: "text/html", Body: []byte(`<meta property="og:site_name" content="Shop Site"><body style="background:#fbfbfb;color:#101010">`)}, nil
	}
	st := sitestyle.New(get, "", nil)
	e.a.Edge.SetSites(st)
	th := &e.a.Config().Pages
	st.Configure(th, []string{"shop.example.com", "blog.example.com"})
	if code, _ := c.do("POST", "/api/pages/site?host=blog.example.com", "", nil); code != http.StatusConflict {
		t.Errorf("a host taking nothing: %d", code)
	}
	if code, _ := c.do("POST", "/api/pages/site?host=*.example.com", "", nil); code != http.StatusBadRequest {
		t.Errorf("a *.domain: %d", code)
	}
	code, body := c.do("POST", "/api/pages/site?host=Shop.Example.com", "", nil)
	var look SiteLook
	if err := json.Unmarshal([]byte(body), &look); code != 200 || err != nil {
		t.Fatalf("read: %d %s", code, body)
	}
	if look.Site == nil || look.Site.Name != "Shop Site" || look.Shown == nil || look.Shown.SiteName != "Shop Site" || look.Shown.Light.Background != "#fbfbfb" {
		t.Errorf("look: %+v", look)
	}
	if code, _ := c.do("POST", "/api/pages/site?host=shop.example.com", "", nil); code != http.StatusTooManyRequests {
		t.Errorf("again at once: %d", code)
	}
	// The editor gets it with the host's theme; the preview shows it.
	_, body = c.do("GET", "/api/pages?host=shop.example.com", "", nil)
	var rep Pages
	if err := json.Unmarshal([]byte(body), &rep); err != nil || rep.Site == nil || rep.Site.Host != "shop.example.com" ||
		rep.Site.Site == nil || len(rep.Site.Site.Logo) != 0 || !slices.Equal(rep.Theme.FromSite, []string{"colors", "name"}) {
		t.Errorf("pages: %v %s", err, body)
	}
	if _, body = c.do("GET", "/api/pages/preview?host=shop.example.com&page=blocked&scheme=light", "", nil); !strings.Contains(body, "--bg: #fbfbfb;") || !strings.Contains(body, "Shop Site") {
		t.Errorf("preview:\n%s", body)
	}
}
