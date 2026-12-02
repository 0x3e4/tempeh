package config

import (
	"strings"
	"testing"
)

func TestMarkdownFor(t *testing.T) {
	c, err := loadYAML(t, `markdown:
  hosts: [docs.example.com, "*.example.org"]
  content_signal: "search=yes, ai-train=no"
  content_signals:
    "*.example.org": "search=yes"
    blog.example.org: "ai-train=yes"
`)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string][2]any{
		"docs.example.com": {true, "search=yes, ai-train=no"},
		"shop.example.com": {false, ""},
		"a.example.org":    {true, "search=yes"},
		"blog.example.org": {true, "ai-train=yes"}, // the closest name decides
		"example.org":      {false, ""},
	} {
		on, sig := c.MarkdownFor(host)
		if on != want[0] || sig != want[1] {
			t.Errorf("%s: %v %q", host, on, sig)
		}
	}
	if c, err = loadYAML(t, "markdown: {hosts: [\"*\"]}\n"); err != nil {
		t.Fatal(err)
	}
	if on, sig := c.MarkdownFor("any.example.net"); !on || sig != "" {
		t.Fatal("*:", on, sig)
	}
	c, _ = loadYAML(t, "")
	if on, _ := c.MarkdownFor("any.example.net"); on {
		t.Fatal("on by default")
	}
	for _, bad := range []string{
		"markdown: {hosts: [\"not a host\"]}",
		"markdown: {content_signal: \"a\\nb\"}",
		"markdown: {content_signals: {\"x.example.com\": \"" + strings.Repeat("a", 300) + "\"}}",
	} {
		if _, err := loadYAML(t, bad+"\n"); err == nil {
			t.Errorf("taken: %s", bad)
		}
	}
}
