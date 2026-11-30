package config

import (
	"strings"
	"testing"
)

// onion_location maps a host on the clear web, by its name, to a v3 onion
// service.
func TestOnionLocation(t *testing.T) {
	const v3 = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"
	c, err := loadYAML(t, "onion_location:\n  Shop.Example.com: "+v3+".onion\n  blog.example.com: https://www."+v3+".onion/\n")
	if err != nil {
		t.Fatal(err)
	}
	got := c.OnionLocations()
	if got["shop.example.com"] != "http://"+v3+".onion" || got["blog.example.com"] != "https://www."+v3+".onion" || len(got) != 2 {
		t.Errorf("%v", got)
	}
	for body, want := range map[string]string{
		"onion_location: {\"*.example.com\": " + v3 + ".onion}":                                    "not a host name",
		"onion_location: {" + v3 + ".onion: " + v3 + ".onion}":                                     "an onion name already",
		"onion_location: {shop.example.com: example.com}":                                          "not a v3 onion name",
		"onion_location: {shop.example.com: " + v3[:16] + ".onion}":                                "not a v3 onion name",
		"onion_location: {shop.example.com: \"" + v3 + ".onion/path\"}":                            "not a v3 onion name",
		"onion_location: {shop.example.com: a, Shop.example.com: b}":                               "",
		"onion_location: {shop.example.com: " + v3 + ".onion, SHOP.example.com: " + v3 + ".onion}": "named twice",
	} {
		_, err := loadYAML(t, body+"\n")
		if err == nil || want != "" && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}
