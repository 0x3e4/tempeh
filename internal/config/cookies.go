package config

import (
	"fmt"
	"strings"
)

// cookieNames checks the names of the cookies tempeh gives visitors: the
// visitor cookie and the clearance. Each must be a cookie name (an RFC 9110
// token, at most 64 bytes), and the two must differ, or one would read the
// other's value. A __Host- or __Secure- name is refused: browsers drop such
// a cookie over plain HTTP, and a client there would be challenged forever.
func cookieNames(visitor, clearance string) error {
	for _, n := range []struct{ key, name string }{
		{"visitor_cookie.name", visitor},
		{"challenge.cookie", clearance},
	} {
		if n.name == "" || len(n.name) > 64 || strings.IndexFunc(n.name, notTchar) >= 0 {
			return fmt.Errorf("%s must be a cookie name: 1 to 64 letters, digits or !#$%%&'*+-.^_`|~, got %q", n.key, n.name)
		}
		if l := strings.ToLower(n.name); strings.HasPrefix(l, "__host-") || strings.HasPrefix(l, "__secure-") {
			return fmt.Errorf("%s: %q needs HTTPS, and browsers would drop it over plain HTTP; pick a name without __Host- or __Secure-", n.key, n.name)
		}
	}
	if visitor == clearance {
		return fmt.Errorf("visitor_cookie.name and challenge.cookie must differ, both are %q", visitor)
	}
	return nil
}

// notTchar reports whether r may not appear in an RFC 9110 token.
func notTchar(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return false
	}
	return !strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}

// checkCookieName checks one cookie name tempeh sets, as cookieNames does.
func checkCookieName(key, name string) error {
	if name == "" || len(name) > 64 || strings.IndexFunc(name, notTchar) >= 0 {
		return fmt.Errorf("%s must be a cookie name: 1 to 64 letters, digits or !#$%%&'*+-.^_`|~, got %q", key, name)
	}
	if l := strings.ToLower(name); strings.HasPrefix(l, "__host-") || strings.HasPrefix(l, "__secure-") {
		return fmt.Errorf("%s: %q needs HTTPS, and browsers would drop it over plain HTTP", key, name)
	}
	return nil
}
