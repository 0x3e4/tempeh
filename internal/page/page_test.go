package page

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func load(t *testing.T, src string) (*Theme, error) {
	t.Helper()
	th := Defaults()
	if err := yaml.Unmarshal([]byte(src), &th); err != nil {
		return nil, err
	}
	return &th, th.Prepare()
}

func render(t *testing.T, th *Theme, p Page) string {
	t.Helper()
	var b bytes.Buffer
	if err := th.Render(&b, p); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestDefaults(t *testing.T) {
	th, err := load(t, "")
	if err != nil {
		t.Fatal(err)
	}
	out := render(t, th, Page{Nonce: "n0nce", Reference: "r-1", Challenge: &Challenge{Token: "tok", Difficulty: 8, Path: "/.tempeh/challenge"}})
	for _, want := range []string{`<html lang="en">`, "<h1>Checking your browser</h1>", `data-token="tok"`, `<script nonce="n0nce">`,
		"--accent: #925a1a;", "@media (prefers-color-scheme: dark)", "<noscript>", "<code>r-1</code>", `data-failed="This browser`} {
		if !strings.Contains(out, want) {
			t.Errorf("challenge page lacks %q", want)
		}
	}
	out = render(t, th, Page{Nonce: "n0nce", Reference: "r-1"})
	if !strings.Contains(out, "<h1>Request blocked</h1>") || strings.Contains(out, "<script") {
		t.Errorf("blocked page:\n%s", out)
	}
}

func TestTheme(t *testing.T) {
	dir := t.TempDir()
	logo := filepath.Join(dir, "logo.svg")
	if err := os.WriteFile(logo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), 0o644); err != nil {
		t.Fatal(err)
	}
	th, err := load(t, `
site_name: "Shop <b>&</b>"
logo: `+logo+`
lang: de
font: serif
light: {accent: "#123456"}
texts:
  title: "</title><script>alert(1)</script>"
  message: "First.\n\nSecond."
  blocked_message: "Write to us."
links:
  - {text: Contact, url: "mailto:help@example.com"}
  - {text: Privacy, url: "https://example.com/privacy"}
hosts:
  docs.example.com: {site_name: Docs, logo: none}
  "*.example.com": {font: mono}
`)
	if err != nil {
		t.Fatal(err)
	}
	out := render(t, th, Page{Nonce: "n", Reference: "r", Challenge: &Challenge{Token: "t", Difficulty: 8, Path: "/x"}})
	for _, want := range []string{`<html lang="de">`, "Shop &lt;b&gt;&amp;&lt;/b&gt;", `<img src="data:image/svg&#43;xml;base64,`,
		"--accent: #123456;", "Georgia", "<p>First.</p><p>Second.</p>", "&lt;/title&gt;&lt;script&gt;",
		`href="mailto:help@example.com"`, `href="https://example.com/privacy"`} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(out, "<script") != 1 {
		t.Errorf("a text got a script on the page:\n%s", out)
	}

	docs := th.For("Docs.Example.com:443")
	if docs.SiteName != "Docs" || docs.HasLogo() || docs.Lang != "de" || docs.Light.Accent != "#123456" || docs.Font != "serif" {
		t.Errorf("docs override: %+v", docs)
	}
	if shop := th.For("shop.example.com"); shop.Font != "mono" || !shop.HasLogo() || shop.SiteName != th.SiteName {
		t.Errorf("wildcard override: %+v", shop)
	}
	if th.For("example.org") != th {
		t.Error("an unlisted host got an override")
	}
	if got := th.HostNames(); len(got) != 2 || got[0] != "*.example.com" {
		t.Errorf("host names: %v", got)
	}
}

func TestInvalid(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.png")
	_ = os.WriteFile(big, bytes.Repeat([]byte{0x89}, maxLogo+1), 0o644)
	html := filepath.Join(dir, "logo.svg")
	_ = os.WriteFile(html, []byte("<html><script>alert(1)</script></html>"), 0o644)
	for _, src := range []string{
		`light: {accent: "red"}`,
		`dark: {background: "#12345"}`,
		`light: {text: "#fff; background: url(//evil.example)"}`,
		`font: "Comic Sans"`,
		`lang: "en\" onload=\"x"`,
		`texts: {title: ""}`,
		`links: [{text: Home, url: "javascript:alert(1)"}]`,
		`links: [{text: Home, url: "//example.com"}]`,
		`links: [{text: "", url: "https://example.com"}]`,
		"logo: " + big,
		"logo: " + html,
		"logo: " + filepath.Join(dir, "missing.png"),
		`hosts: {"a.*.com": {font: mono}}`,
		`hosts: {a.example.com: {fonts: mono}}`,
		`hosts: {a.example.com: {light: {accent: blue}}}`,
		`hosts: {a.example.com: {hosts: {b.example.com: {}}}}`,
	} {
		if _, err := load(t, src); err == nil {
			t.Errorf("accepted %s", src)
		}
	}
}

func TestDraft(t *testing.T) {
	dir := t.TempDir()
	logo := filepath.Join(dir, "logo.png")
	_ = os.WriteFile(logo, append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 32)...), 0o644)
	th, err := load(t, "logo: "+logo)
	if err != nil {
		t.Fatal(err)
	}
	d, err := th.Draft([]byte(`{"site_name": "Draft", "light": {"accent": "#abcdef"}, "links": [{"text": "Help", "url": "https://example.com/help"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.SiteName != "Draft" || d.Light.Accent != "#abcdef" || d.Light.Text != th.Light.Text || !d.HasLogo() || len(th.Links) != 0 {
		t.Errorf("draft: %+v", d)
	}
	for _, bad := range []string{`{"logo": "/etc/passwd"}`, `{"hosts": {}}`, `{"light": {"accent": "url(x)"}}`, `{"texts": {"title": ""}}`, `not json`} {
		if _, err := th.Draft([]byte(bad), nil); err == nil {
			t.Errorf("draft accepted %s", bad)
		}
	}
}

func TestPreview(t *testing.T) {
	th, _ := load(t, "")
	out := render(t, th, Page{Nonce: "n", Reference: "preview", Challenge: &Challenge{}, Preview: true, Scheme: "dark"})
	if strings.Contains(out, "<script") || strings.Contains(out, "@media (prefers-color-scheme") ||
		!strings.Contains(out, "color-scheme: dark; --bg: #0c0b08;") || !strings.Contains(out, `<html lang="en" class="js">`) {
		t.Errorf("dark preview:\n%s", out)
	}
	if csp := CSP("n", false, true); !strings.Contains(csp, "frame-ancestors 'self'") || strings.Contains(csp, "script-src") {
		t.Errorf("preview CSP: %s", csp)
	}
}

func TestWaitChallenge(t *testing.T) {
	th, err := load(t, "")
	if err != nil {
		t.Fatal(err)
	}
	refresh := "/.tempeh/challenge?wait=tok&to=%2Fa%3Fb%3D1%26c%3D%22"
	out := render(t, th, Page{Nonce: "n0nce", Reference: "r-1", Challenge: &Challenge{Path: "/.tempeh/challenge", Refresh: refresh, Wait: 5}})
	for _, want := range []string{`<html lang="en" class="wait">`, `<meta http-equiv="refresh" content="5; url=/.tempeh/challenge?wait=tok&amp;to=%2Fa%3Fb%3D1%26c%3D%22">`,
		"animation: fill 5s linear both"} {
		if !strings.Contains(out, want) {
			t.Errorf("wait page lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"<script", "<noscript>", "data-token"} {
		if strings.Contains(out, not) {
			t.Errorf("wait page has %q", not)
		}
	}

	// Either: the proof of work, and the wait inside noscript.
	out = render(t, th, Page{Nonce: "n0nce", Reference: "r-1", Challenge: &Challenge{Token: "tok", Difficulty: 8, Path: "/.tempeh/challenge", Refresh: refresh, Wait: 5}})
	for _, want := range []string{`<html lang="en">`, `<noscript><meta http-equiv="refresh" content="5; url=`, `<script nonce="n0nce">`, `data-token="tok"`} {
		if !strings.Contains(out, want) {
			t.Errorf("either page lacks %q", want)
		}
	}
	if strings.Contains(out, "This check needs JavaScript") {
		t.Error("either page says it needs JavaScript")
	}
}

func TestTranslations(t *testing.T) {
	th, err := load(t, `
texts:
  blocked_message: Write to help@example.com.
translations:
  de: {blocked_message: Schreiben Sie an help@example.com.}
  pt-BR: {title: Verificando seu navegador}
hosts:
  shop.example.com:
    translate: false
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ accept, lang, title, blocked string }{
		{"", "en", "Checking your browser", "Write to help@example.com."},
		{"de-AT,de;q=0.9,en;q=0.8", "de", "Browser wird geprüft", "Schreiben Sie an help@example.com."},
		{"fr-CH, fr;q=0.9", "fr", "Vérification de votre navigateur", "Write to help@example.com."}, // changed, not translated
		{"pt-BR", "pt-BR", "Verificando seu navegador", "Write to help@example.com."},
		{"pt-PT", "pt", "Verificação do navegador", "Write to help@example.com."},
		{"zh-TW, ja;q=0.5", "ja", "ブラウザを確認しています", ""},
		{"zh-CN", "zh-Hans", "正在检查您的浏览器", ""},
		{"xx, de;q=0", "en", "Checking your browser", ""},
		{"de;q=0.1, sv", "sv", "Din webbläsare kontrolleras", ""},
		{"it", "it", "Verifica del browser", "Write to help@example.com."},
	} {
		l := th.In(c.accept)
		if l.Lang != c.lang || l.Texts.Title != c.title || c.blocked != "" && l.Texts.BlockedMessage != c.blocked {
			t.Errorf("%q: got %s %q %q", c.accept, l.Lang, l.Texts.Title, l.Texts.BlockedMessage)
		}
	}
	out := render(t, th.In("de"), Page{Nonce: "n", Reference: "r"})
	if !strings.Contains(out, `<html lang="de">`) || !strings.Contains(out, "<h1>Anfrage blockiert</h1>") || !strings.Contains(out, "Referenz <code>r</code>") {
		t.Errorf("German blocked page:\n%s", out)
	}
	if l := th.For("shop.example.com").In("de"); l.Lang != "en" {
		t.Errorf("translate: false still translates to %s", l.Lang)
	}
	for _, bad := range []string{"translations: {\"d e\": {title: x}}", "translations: {de: {title: \"\"}}\ntexts: {title: \"\"}"} {
		if _, err := load(t, bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	// Every language of tempeh's own has every text.
	for tag, x := range builtin {
		if err := x.check(tag, true); err != nil {
			t.Error(err)
		}
	}
}

func TestErrorPages(t *testing.T) {
	th, err := load(t, "errors: [404, 500, 503]\nhosts: {api.example.com: {errors: []}}")
	if err != nil {
		t.Fatal(err)
	}
	for status, want := range map[int]string{
		404: "<h1>Page not found</h1>", 410: "<h1>Page not found</h1>", 403: "<h1>Access denied</h1>",
		502: "<h1>Site not available</h1>", 504: "<h1>Site not available</h1>",
		500: "<h1>Something went wrong</h1>", 507: "<h1>Something went wrong</h1>",
		400: "<h1>Request not possible</h1>", 429: "<h1>Request not possible</h1>",
		421: "<h1>Page not found</h1>", // a host not served here: no start page to link to
	} {
		out := render(t, th, Page{Nonce: "n0nce", Reference: "r-1", Error: status})
		home := strings.Contains(out, `<a href="/">Go to the start page</a>`)
		if !strings.Contains(out, want) || !strings.Contains(out, `<p class="status">`+strconv.Itoa(status)+`</p>`) ||
			!strings.Contains(out, "<code>r-1</code>") || strings.Contains(out, "<script") || home != (status < 500 && status != 421) {
			t.Errorf("%d: page lacks %q, or the start page link is wrong (%v):\n%s", status, want, home, out)
		}
	}
	if !th.Replaces(404) || th.Replaces(502) || th.For("api.example.com").Replaces(404) {
		t.Error("Replaces does not follow errors and its host override")
	}
	out := render(t, th.In("de"), Page{Nonce: "n0nce", Reference: "r-1", Error: 503})
	if !strings.Contains(out, "<h1>Seite nicht erreichbar</h1>") || !strings.Contains(out, "<title>Seite nicht erreichbar · Tempeh</title>") {
		t.Errorf("German 503:\n%s", out)
	}

	for _, src := range []string{"errors: [401]", "errors: [407]", "errors: [302]", "errors: [600]",
		"texts: {home: \"\"}", "translations: {de: {not_found_title: \"   \"}}"} {
		if _, err := load(t, src); err == nil {
			t.Errorf("%q: accepted", src)
		}
	}
}

// A draft is decoded into a copy: the live theme's lists stay as they are,
// even when the draft is refused.
func TestDraftLeavesTheThemeAlone(t *testing.T) {
	th, err := load(t, "errors: [500, 502, 503]")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := th.Draft([]byte(`{"errors": [401, 407, 404]}`), nil); err == nil {
		t.Fatal("401 and 407 accepted")
	}
	if len(th.Errors) != 3 || th.Errors[0] != 500 || th.Errors[2] != 503 {
		t.Fatalf("the live list changed: %v", th.Errors)
	}
}

// The image of a link preview: tempeh's PNG for its own logo, a raster logo
// as it is, nothing for SVG (chat apps don't show it) or no logo.
func TestPreviewImage(t *testing.T) {
	dir := t.TempDir()
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	_ = os.WriteFile(filepath.Join(dir, "logo.png"), png, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "logo.svg"), svg, 0o644)
	for logo, want := range map[string]string{"": "image/png", NoLogo: "", filepath.Join(dir, "logo.png"): "image/png", filepath.Join(dir, "logo.svg"): ""} {
		th := Defaults()
		th.Logo = logo
		if err := th.Prepare(); err != nil {
			t.Fatalf("%q: %v", logo, err)
		}
		img, typ := th.PreviewImage()
		if typ != want || (want == "") != (img == nil) || want != "" && !bytes.HasPrefix(img, []byte("\x89PNG")) {
			t.Errorf("%q: %s, %d bytes", logo, typ, len(img))
		}
		if logo == filepath.Join(dir, "logo.png") && !bytes.Equal(img, png) {
			t.Errorf("a raster logo was not taken as it is")
		}
	}
}
