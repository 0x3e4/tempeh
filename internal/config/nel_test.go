package config

import (
	"strings"
	"testing"
	"time"
)

// nel asks for reports on the hosts tempeh serves, or those nel.hosts names.
func TestNEL(t *testing.T) {
	c, err := loadYAML(t, "hosts: [shop.example.com, \"*.example.net\"]\nnel: {enabled: true, hosts: [\"*.example.net\", other.example.org]}\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"a.example.net": true, "shop.example.com": false, "other.example.org": false} {
		if c.NELFor(host) != want {
			t.Errorf("%s: %v", host, !want)
		}
	}
	if c.NEL.MaxAge != 7*24*time.Hour {
		t.Errorf("max_age %s", c.NEL.MaxAge)
	}
	c, _ = loadYAML(t, "nel: {enabled: true}\n")
	if !c.NELFor("any.example.com") {
		t.Error("every host served")
	}
	c, _ = loadYAML(t, "nel: {hosts: [shop.example.com]}\n")
	if c.NELFor("shop.example.com") {
		t.Error("off")
	}
	for body, want := range map[string]string{
		"nel: {max_age: 10s}":     "nel.max_age",
		"nel: {max_age: 9000h}":   "nel.max_age",
		"nel: {hosts: [\"a b\"]}": "nel.hosts",
	} {
		if _, err := loadYAML(t, body+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", body, err)
		}
	}
}
