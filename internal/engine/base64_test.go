package engine

import (
	"slices"
	"strings"
	"testing"
)

func TestBadPadding(t *testing.T) {
	a := func(n int) string { return strings.Repeat("A", n) }
	for _, c := range []struct {
		s   string
		bad bool
	}{
		{a(64) + "=", true}, // the example in the advisory
		{a(64) + "==", true},
		{a(63) + "==", true},
		{a(61) + "===", true},
		{a(60) + "====", true},
		{a(63) + "=", false}, // valid
		{a(62) + "==", false},
		{a(64), false}, // unpadded, as base64url often is
		{a(15) + "=", false},
		{"dXNlcjpwYXNzd29yZDEyMw=", true},
		{"dXNlcjpwYXNzd29yZDEyMw==", false},
		{`"` + a(64) + `="`, true},
		{"not base64 at all, really=", false},
		{a(20) + "!" + a(20) + "=", false},
		{"", false},
		{"=", false},
	} {
		if got := badPadding(c.s); got != c.bad {
			t.Errorf("badPadding(%q) = %v", c.s, got)
		}
	}
}

func TestBadBase64Places(t *testing.T) {
	bad, good := strings.Repeat("A", 64)+"=", "dXNlcjpwYXNzd29yZDEyMw=="
	for _, c := range []struct {
		name string
		r    Request
		want []string
	}{
		{"clean", Request{Path: "/api/v1/items", Query: "a=1&search_query_text=&token=" + good,
			Headers: map[string]string{"authorization": "Basic " + good, "cookie": "averyveryverylongcookiename=; s=" + good}}, nil},
		{"long query names with empty values", Request{Query: "averyveryverylongparameter=&anotherveryverylongname=&x="}, nil},
		{"query value", Request{Query: "x=1&token=" + bad}, []string{"query:token"}},
		{"query value encoded", Request{Query: "token=" + strings.Repeat("A", 64) + "%3D"}, []string{"query:token"}},
		{"path segment", Request{Path: "/reset/" + bad + "/confirm"}, []string{"path"}},
		{"basic auth", Request{Headers: map[string]string{"authorization": "Basic " + bad}}, []string{"header:authorization"}},
		{"header parameter", Request{Headers: map[string]string{"signature": `keyId="k1",signature="` + bad + `"`}}, []string{"header:signature"}},
		{"cookie", Request{Headers: map[string]string{"cookie": "theme=dark; SESSION=" + bad}}, []string{"cookie:SESSION"}},
		{"cookie over HTTP/2", Request{Headers: map[string]string{"cookie": "theme=dark, SESSION=" + bad}}, []string{"cookie:SESSION"}},
		{"several", Request{Query: "t=" + bad, Headers: map[string]string{"x-token": bad, "cookie": "c=" + bad}},
			[]string{"query:t", "cookie:c", "header:x-token"}},
	} {
		if got := badBase64(&c.r); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// The rules see it as req.bad_base64, a list (empty, never null).
	r := Request{Headers: map[string]string{}}
	if got, ok := r.Activation()["req"].(map[string]any)["bad_base64"].([]string); !ok || got == nil || len(got) != 0 {
		t.Fatalf("activation: %#v", r.Activation()["req"].(map[string]any)["bad_base64"])
	}
}
