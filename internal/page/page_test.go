package page

import (
	"bytes"
	"os"
	"path/filepath"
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
		"--accent: #2f6f3e;", "@media (prefers-color-scheme: dark)", "<noscript>", "<code>r-1</code>", `data-failed="This browser`} {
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
  docs.example.com: {site_name: Docs, logo: ""}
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
	d, err := th.Draft([]byte(`{"site_name": "Draft", "light": {"accent": "#abcdef"}, "links": [{"text": "Help", "url": "https://example.com/help"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if d.SiteName != "Draft" || d.Light.Accent != "#abcdef" || d.Light.Text != th.Light.Text || !d.HasLogo() || len(th.Links) != 0 {
		t.Errorf("draft: %+v", d)
	}
	for _, bad := range []string{`{"logo": "/etc/passwd"}`, `{"hosts": {}}`, `{"light": {"accent": "url(x)"}}`, `{"texts": {"title": ""}}`, `not json`} {
		if _, err := th.Draft([]byte(bad)); err == nil {
			t.Errorf("draft accepted %s", bad)
		}
	}
}

func TestPreview(t *testing.T) {
	th, _ := load(t, "")
	out := render(t, th, Page{Nonce: "n", Reference: "preview", Challenge: &Challenge{}, Preview: true, Scheme: "dark"})
	if strings.Contains(out, "<script") || strings.Contains(out, "@media (prefers-color-scheme") ||
		!strings.Contains(out, "color-scheme: dark; --bg: #111311;") || !strings.Contains(out, `<html lang="en" class="js">`) {
		t.Errorf("dark preview:\n%s", out)
	}
	if csp := CSP("n", false, true); !strings.Contains(csp, "frame-ancestors 'self'") || strings.Contains(csp, "script-src") {
		t.Errorf("preview CSP: %s", csp)
	}
}
