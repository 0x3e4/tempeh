package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestChallengeAuthAndTLSConfig(t *testing.T) {
	cases := map[string]bool{
		"challenge: {method: wait}":                             true,
		"challenge: {method: either, wait: 10s}":                true,
		"challenge: {method: refresh}":                          false,
		"challenge: {wait: 0s}":                                 false,
		"challenge: {wait: 31s}":                                false,
		"challenge: {wait: 1500ms}":                             false,
		"auth: {enabled: true}":                                 false, // nobody may ask
		"auth: {enabled: true}\ntrusted_proxies: [172.30.0.10]": true,
		"pages: {translate: false}":                             true,
		"pages: {translations: {de: {title: Moment}}}":          true,
		"pages: {translations: {\"not a tag\": {title: x}}}":    false,
		"tls: {cert: a.pem}":                                    false, // no key
		"tls: {certificates: [{cert: a.pem, key: a.key}]}":      true,
		"tls: {certificates: [{cert: a.pem}]}":                  false,
		"tls: {dir: /etc/letsencrypt/live, reload: 30s}":        true,
		"tls: {reload: 0s}":                                     true,
		"tls: {reload: 5s}":                                     false,
	}
	for yaml, ok := range cases {
		f := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(f, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(f); (err == nil) != ok {
			t.Errorf("%q: err = %v", yaml, err)
		}
	}
}
