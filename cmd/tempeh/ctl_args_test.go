package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/state"
)

// "-" is standard input, not a flag: the flags after it count.
func TestSplitArg(t *testing.T) {
	for _, c := range []struct {
		args, rest []string
		arg        string
	}{
		{[]string{"rule.yml", "-mode", "enforce"}, []string{"-mode", "enforce"}, "rule.yml"},
		{[]string{"-", "-mode", "enforce"}, []string{"-mode", "enforce"}, "-"},
		{[]string{"-mode", "enforce", "-"}, []string{"-mode", "enforce", "-"}, ""},
		{nil, nil, ""},
	} {
		if arg, rest := splitArg(c.args); arg != c.arg || !slices.Equal(rest, c.rest) {
			t.Errorf("%q: %q %q", c.args, arg, rest)
		}
	}
}

// An address with a typo is no fingerprint.
func TestBanKind(t *testing.T) {
	for value, want := range map[string]string{
		"192.0.2.7": "ip", "2001:db8::1": "ip", "192.0.2.0/24": "cidr", "2001:db8::/48": "cidr",
		"t13d1516h2_8daaf6152771_02713d6af862": "ja4", "q13d0312h3_55b375c5d22e_06cda9e17597": "ja4",
		"t00d0100Zz_000000000000_9d2f1a7a3a1c": "ja4", "cd08e31494f9531f560d64c695473da9": "ja4",
		"0a1b2c3d4e5f": "swarm", "0a1b2c3d4e5f@shop.example.com": "swarm",
		"999.1.1.1": "", "192.0.2.0/33": "", "192.0.2": "", "shop.example.com": "", "t13d1516h2": "", "nonsense": "",
	} {
		kind, err := banKind(value)
		if kind != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v; want %q", value, kind, err, want)
		}
	}
}

// A category's rule in tempeh.yaml was set at no time.
func TestPrintBotsFromConfig(t *testing.T) {
	var b bytes.Buffer
	printBots(&b, &api.BotsReport{Categories: []string{"ai_crawler"}, Rules: []state.BotRule{{Category: "ai_crawler", Action: state.BotBlock, By: "tempeh.yaml"}}})
	if got := b.String(); got != "ai_crawler\tall blocked\tset by tempeh.yaml\n" {
		t.Errorf("%q", got)
	}
	if js, _ := json.Marshal(state.BotRule{Category: "ai_crawler", Action: state.BotBlock}); strings.Contains(string(js), "added") {
		t.Errorf("a time that is none: %s", js)
	}
}

// Unblocking says which bans stay: those a person made.
func TestCtlUnblock(t *testing.T) {
	bans := `[{"id":"aa","kind":"ip","value":"198.51.100.7","reason":"by hand"},{"id":"bb","kind":"cidr","value":"198.51.0.0/16","reason":""},{"id":"cc","kind":"ip","value":"198.51.100.8"},{"id":"dd","kind":"ja4","value":"t13d1516h2_8daaf6152771_02713d6af862"}]`
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		switch r.URL.Path {
		case "/v1/blocklist":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/bans":
			io.WriteString(w, bans)
		default:
			io.WriteString(w, "{}")
		}
	}))
	defer srv.Close()
	said, err := os.Create(filepath.Join(t.TempDir(), "said"))
	if err != nil {
		t.Fatal(err)
	}
	out := os.Stdout
	os.Stdout = said
	err = (&ctl{base: srv.URL}).unblock([]string{"198.51.100.7"})
	os.Stdout = out
	said.Close()
	got, _ := os.ReadFile(said.Name())
	if err != nil || asked[0] != "DELETE /v1/blocklist?prefix=198.51.100.7%2F32" {
		t.Fatalf("%v, asked %q", err, asked)
	}
	for s, want := range map[string]bool{"unban aa": true, "unban bb": true, "unban cc": false, "unban dd": false} {
		if strings.Contains(string(got), s) != want {
			t.Errorf("%s: want %v in\n%s", s, want, got)
		}
	}
}
