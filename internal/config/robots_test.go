package config

import (
	"strings"
	"testing"
)

// robots.hosts gives a host's own robots.txt, the closest name deciding,
// its lines with \n line ends.
func TestRobotsFor(t *testing.T) {
	c, err := loadYAML(t, "robots:\n  hosts:\n"+
		"    \"*.example.com\": {mode: add, text: \"User-agent: GPTBot\\r\\nDisallow: /\\r\\n\"}\n"+
		"    Shop.example.com: {mode: replace, text: \"User-agent: *\\nAllow: /\\n\"}\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"shop.example.com": "replace", // its own name, over *.example.com
		"www.example.com":  "add",
		"example.com":      "", // not under *.example.com
		"shop.example.org": "",
	} {
		e, ok := c.RobotsFor(host)
		if ok != (want != "") || e.Mode != want {
			t.Errorf("%s: %q %v, want %q", host, e.Mode, ok, want)
		}
	}
	if e, _ := c.RobotsFor("www.example.com"); e.Text != "User-agent: GPTBot\nDisallow: /\n" {
		t.Errorf("lines %q: \\r\\n not made \\n", e.Text)
	}
	if c, _ := loadYAML(t, ""); len(c.Robots.Hosts) != 0 {
		t.Error("no entry by default")
	}
	for in, want := range map[string]string{
		"robots: {hosts: {\"a b\": {mode: add, text: \"User-agent: x\"}}}":                                                            "not a host name",
		"robots: {hosts: {\"*\": {mode: add, text: \"User-agent: x\"}}}":                                                              "not a host name",
		"robots: {hosts: {a.example.com: {mode: add, text: \"User-agent: x\"}, A.example.com: {mode: add, text: \"User-agent: y\"}}}": "name the same host",
		"robots: {hosts: {a.example.com: {mode: merge, text: \"User-agent: x\"}}}":                                                    "mode: add or replace",
		"robots: {hosts: {a.example.com: {mode: add, text: \"Disallow: /\"}}}":                                                        "start with User-agent",
		"robots: {hosts: {a.example.com: {mode: add, text: \"User-agent: x\", nope: 1}}}":                                             "nope",
	} {
		if _, err := loadYAML(t, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
}

// The lines of an entry are robots.txt lines a crawler reads as meant.
func TestCheckRobotsHost(t *testing.T) {
	ok := []RobotsHost{
		{Mode: RobotsAdd, Text: "User-agent: GPTBot\nDisallow: /\n"},
		{Mode: RobotsAdd, Text: "# training crawlers\n\nUser-agent: CCBot\nUser-agent: GPTBot\nDisallow: /private # not there\nCrawl-delay: 10\n"},
		{Mode: RobotsAdd, Text: "Sitemap: https://shop.example.com/sitemap.xml\n"}, // for every group
		{Mode: RobotsAdd, Text: "Sitemap: https://shop.example.com/s.xml\nUser-agent: x\nDisallow: /\n"},
		{Mode: RobotsReplace, Text: ""}, // an empty file: everything allowed
		{Mode: RobotsReplace, Text: "Disallow: /tmp\nUser-agent: *\nDisallow: /\n"},
		{Mode: RobotsReplace, Text: "User-agent: *\r\nDisallow: /\r"},
		{Mode: RobotsAdd, Text: "User-agent: *\n\tDisallow: /a\n"},
	}
	for _, e := range ok {
		if err := CheckRobotsHost(e); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	for _, c := range []struct {
		e    RobotsHost
		want string
	}{
		{RobotsHost{Mode: "", Text: "User-agent: x"}, "mode: add or replace"},
		{RobotsHost{Mode: "off", Text: "User-agent: x"}, "mode: add or replace"},
		{RobotsHost{Mode: RobotsAdd, Text: ""}, "nothing to add"},
		{RobotsHost{Mode: RobotsAdd, Text: "# only a comment\n\n"}, "nothing to add"},
		{RobotsHost{Mode: RobotsAdd, Text: "Disallow: /\nUser-agent: x\n"}, "line 1: lines added"},
		{RobotsHost{Mode: RobotsAdd, Text: "# x\nCrawl-delay: 5\n"}, "line 2: lines added"},
		{RobotsHost{Mode: RobotsReplace, Text: "User-agent: *\nDisallow /\n"}, "line 2: not a field"},
		{RobotsHost{Mode: RobotsReplace, Text: "<html>\n"}, "line 1: not a field"},
		{RobotsHost{Mode: RobotsReplace, Text: "User agent: *\n"}, "line 1: not a field"},
		{RobotsHost{Mode: RobotsReplace, Text: ": x\n"}, "line 1: not a field"},
		{RobotsHost{Mode: RobotsReplace, Text: "User-agent: *\nDisallow: /a\x00b\n"}, "line 2: a control character"},
		{RobotsHost{Mode: RobotsReplace, Text: "User-agent: *\nDisallow: /a\u2028b\n"}, "U+2028"},
		{RobotsHost{Mode: RobotsReplace, Text: "User-agent: *\nDisallow: /a\u0085b\n"}, "U+0085"},
		{RobotsHost{Mode: RobotsReplace, Text: "\ufeffUser-agent: *\n"}, "U+FEFF"},
		{RobotsHost{Mode: RobotsReplace, Text: "User-agent: *\nDisallow: /\xff\n"}, "not UTF-8"},
		{RobotsHost{Mode: RobotsReplace, Text: "User-agent: *\n" + strings.Repeat("Disallow: /x\n", MaxRobotsText/12)}, "at most 64 KiB"},
	} {
		if err := CheckRobotsHost(c.e); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q (%s): %v, want %q", c.e.Text, c.e.Mode, err, c.want)
		}
	}
	for _, c := range []struct {
		e    RobotsHost
		want string
	}{
		{RobotsHost{Mode: RobotsAdd, Text: "User-agent:\nDisallow: /\n"}, "line 1: User-agent names no bot"},
		{RobotsHost{Mode: RobotsAdd, Text: "\n\nUser-agent: x\nUser-agent: / \t\nDisallow: /\n"}, "line 4: User-agent names no bot"},
		{RobotsHost{Mode: RobotsReplace, Text: "\r\n\r\nDisallow /\n"}, "line 3: not a field"},
	} {
		if err := CheckRobotsHost(c.e); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q (%s): %v, want %q", c.e.Text, c.e.Mode, err, c.want)
		}
	}
	// \r\n counts as one: a file written on Windows fits as on Unix.
	text := "User-agent: *\r\n" + strings.Repeat("Disallow: /x\r\n", (MaxRobotsText-20)/13)
	if err := CheckRobotsHost(RobotsHost{Mode: RobotsReplace, Text: text}); err != nil {
		t.Errorf("\\r\\n lines under the bound once made \\n: %v", err)
	}
}

// The lines go out tidied: \n line ends, no space or tab around a line,
// no empty line at the start or end, a newline after the last.
func TestRobotsLines(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"\n \r\n\t\r":                "",
		"User-agent: x\nDisallow: /": "User-agent: x\nDisallow: /\n",
		"\n\n\tUser-agent: x \r\n\r\n  Disallow: /\t\r\r": "User-agent: x\n\nDisallow: /\n",
		"User-agent: a\r\nDisallow: /a b\n\n":             "User-agent: a\nDisallow: /a b\n",
	} {
		if got := RobotsLines(in); got != want {
			t.Errorf("RobotsLines(%q) = %q, want %q", in, got, want)
		}
	}
}
