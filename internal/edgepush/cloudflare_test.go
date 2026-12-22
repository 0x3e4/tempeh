package edgepush

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testList    = "fedcba9876543210fedcba9876543210"
	testToken   = "cfut_abcdefghijklmnopqrstuvwxyz0123456789"
)

type cfItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment,omitempty"`
}

// fakeCloudflare is the part of the API tempeh asks.
type fakeCloudflare struct {
	*httptest.Server
	kind   string
	items  []cfItem
	reads  int                                               // of the items
	answer func(w http.ResponseWriter, r *http.Request) bool // true: it answered
}

func newFake(t *testing.T, items ...cfItem) (*fakeCloudflare, *Client, Cloudflare) {
	f := &fakeCloudflare{kind: "ip", items: items}
	path := "/accounts/" + testAccount + "/rules/lists/" + testList
	reply := func(w http.ResponseWriter, code int, body map[string]any) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(body)
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.answer != nil && f.answer(w, r) {
			return
		}
		switch {
		case r.Method != "GET":
			t.Errorf("%s %s: a look only reads", r.Method, r.URL)
		case r.Header.Get("Authorization") != "Bearer "+testToken:
			reply(w, 403, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "Authentication error"}}})
		case r.URL.Path == path:
			reply(w, 200, map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"id": testList, "name": "tempeh_blocks", "kind": f.kind, "num_items": len(f.items)}})
		case r.URL.Path == path+"/items":
			f.reads++
			n, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
			from, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
			to := min(from+n, len(f.items))
			body := map[string]any{"success": true, "result": f.items[from:to]}
			if to < len(f.items) {
				body["result_info"] = map[string]any{"cursors": map[string]any{"after": strconv.Itoa(to)}}
			}
			reply(w, 200, body)
		default:
			reply(w, 404, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10001, "message": "could not find list"}}})
		}
	}))
	t.Cleanup(f.Close)
	c := NewClient(nil)
	c.base = f.URL
	return f, c, Cloudflare{Account: testAccount, List: testList, Token: testToken}
}

// mine is an entry of tempeh's.
func mine(n int, ip string) cfItem {
	return cfItem{ID: fmt.Sprintf("%032x", n), IP: ip, Comment: Mark{Ban: fmt.Sprintf("%012x", n), Until: t0}.String()}
}

func TestCloudflareRead(t *testing.T) {
	f, c, l := newFake(t)
	for i := range 1203 {
		f.items = append(f.items, mine(i, fmt.Sprintf("8.8.%d.%d", i>>8, i&255)))
	}
	f.items[0].IP = "8.8.0.0/32" // as the API's example shows a single address
	f.items[1].IP = "2001:4860::/32"
	got, err := c.Read(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "tempeh_blocks" || len(got.Entries) != 1203 || got.Foreign != 0 || f.reads != 3 {
		t.Fatalf("%s: %d entries, %d foreign, in %d pages", got.Name, len(got.Entries), got.Foreign, f.reads)
	}
	e := got.Entries[1202]
	if e.Prefix != netip.MustParsePrefix("8.8.4.178/32") || e.Ban != "0000000004b2" || !e.Until.Equal(t0) || e.ID != fmt.Sprintf("%032x", 1202) {
		t.Fatalf("the last entry: %+v", e)
	}
	if p := got.Entries[0].Prefix.String() + " " + got.Entries[1].Prefix.String(); p != "8.8.0.0/32 2001:4860::/32" {
		t.Fatal(p)
	}
}

// A list with an entry someone else made is not read to its end.
func TestCloudflareForeign(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"), cfItem{ID: "x", IP: "9.9.9.9", Comment: "our office"})
	for i := range 2000 {
		f.items = append(f.items, mine(i, "8.8.8.8"))
	}
	got, err := c.Read(context.Background(), l)
	if err != nil || got.Foreign != 1 || got.Example != "9.9.9.9" || f.reads != 1 {
		t.Fatalf("%+v, %v, %d pages", got.Foreign, err, f.reads)
	}
}

func TestCloudflareRefusals(t *testing.T) {
	envelope := func(code int, msg string, h ...string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			for i := 0; i < len(h); i += 2 {
				w.Header().Set(h[i], h[i+1])
			}
			w.WriteHeader(code)
			fmt.Fprint(w, msg)
			return true
		}
	}
	page := func(body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/items") {
				return false
			}
			fmt.Fprint(w, body)
			return true
		}
	}
	for name, c := range map[string]struct {
		kind   string
		token  string
		list   string
		answer func(http.ResponseWriter, *http.Request) bool
		want   string
	}{
		"wrong token":       {token: strings.Replace(testToken, "a", "b", 1), want: "Account Filter Lists: Read"},
		"no such list":      {list: testAccount, want: "no such list"},
		"a list of hosts":   {kind: "hostname", want: "of the type IP"},
		"too many requests": {answer: envelope(429, `{"success":false,"errors":[]}`, "Retry-After", "120"), want: "too many requests"},
		"no JSON":           {answer: envelope(200, "<html>"), want: "not what its API gives"},
		"an error page":     {answer: envelope(502, "<html>"), want: "Cloudflare answered 502"},
		"success false":     {answer: envelope(200, `{"success":false,"errors":[{"message":"a\u202eb\nc"}]}`), want: "Cloudflare answered 200: a b c"},
		"a redirect":        {answer: envelope(302, "", "Location", "https://example.com/"), want: "Cloudflare answered 302"},
		"too large":         {answer: envelope(200, `{"success":true,"result":{"kind":"`+strings.Repeat("x", maxAnswer)+`"}}`), want: "too large"},
		"in circles":        {answer: page(`{"success":true,"result":[],"result_info":{"cursors":{"after":"again"}}}`), want: "round in circles"},
		"no list of items":  {answer: page(`{"success":true,"result":{"a":1}}`), want: "for a list"},
		"names the token":   {answer: envelope(400, `{"success":false,"errors":[{"message":"bad `+testToken+`"}]}`), want: "bad [token]"},
	} {
		t.Run(name, func(t *testing.T) {
			f, client, l := newFake(t)
			f.answer = c.answer
			if c.kind != "" {
				f.kind = c.kind
			}
			if c.token != "" {
				l.Token = c.token
			}
			if c.list != "" {
				l.List = c.list
			}
			_, err := client.Read(context.Background(), l)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), l.Token) {
				t.Fatalf("%v; want %q, and never the token", err, c.want)
			}
		})
	}
	f, client, l := newFake(t)
	f.Close()
	if _, err := client.Read(context.Background(), l); err == nil || !strings.HasPrefix(err.Error(), "Cloudflare's API was not reached: ") || strings.Contains(err.Error(), testAccount) {
		t.Fatalf("nobody there: %v", err)
	}
}

// More entries than tempeh ever makes are not read.
func TestCloudflareTooMany(t *testing.T) {
	f, client, l := newFake(t)
	n := 0
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/items") {
			return false
		}
		n++
		fmt.Fprintf(w, `{"success":true,"result":[],"result_info":{"cursors":{"after":"%d"}}}`, n)
		return true
	}
	if _, err := client.Read(context.Background(), l); err == nil || n != maxListed/cloudflarePage+1 {
		t.Fatalf("%v after %d pages", err, n)
	}
}

// Nor is one whose pages hold more than was asked for, whatever it says of
// itself.
func TestCloudflareOverfull(t *testing.T) {
	f, client, l := newFake(t)
	const each = 20000
	page := `{"success":true,"result":[` + strings.TrimSuffix(strings.Repeat(`{"ip":"8.8.8.8","comment":"tempeh ban 0123456789ab until lifted"},`, each), ",") + `]`
	n := 0
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/items") {
			return false
		}
		n++
		fmt.Fprintf(w, `%s,"result_info":{"cursors":{"after":"%d"}}}`, page, n)
		return true
	}
	if _, err := client.Read(context.Background(), l); err == nil || !strings.Contains(err.Error(), "more entries than") || n != maxListed/each+1 {
		t.Fatalf("%v after %d pages", err, n)
	}
}

func TestMark(t *testing.T) {
	for _, m := range []Mark{{Ban: "0123456789ab", Until: t0}, {Ban: "0123456789ab"}} {
		got, ok := ParseMark(m.String())
		if !ok || got.Ban != m.Ban || !got.Until.Equal(m.Until) {
			t.Fatalf("%q: %+v, %v", m, got, ok)
		}
	}
	if s := (Mark{Ban: "0123456789ab", Until: t0.In(time.FixedZone("", 3600))}).String(); s != "tempeh ban 0123456789ab until 2027-01-02T12:00:00Z" {
		t.Fatal(s)
	}
	for _, s := range []string{"", "tempeh", "our office", "tempeh ban 0123456789ab until 2027-13-02T12:00:00Z", "tempeh ban 0123456789AB until lifted",
		"tempeh ban 0123456789ab until lifted ", "x tempeh ban 0123456789ab until lifted", "tempeh ban 0123456789ab until lifted\n"} {
		if m, ok := ParseMark(s); ok {
			t.Fatalf("%q is taken for %+v", s, m)
		}
	}
}

func TestCheckCloudflareToken(t *testing.T) {
	for s, ok := range map[string]bool{testToken: true, "cfat_" + strings.Repeat("a", 48): true, strings.Repeat("aB3-", 10): true,
		"": false, "short": false, "cfk_" + strings.Repeat("a", 40): false, strings.Repeat("0123456789abcdef", 3)[:37]: false, testToken + "\n" + testToken: false, "Bearer " + testToken: false} {
		if err := CheckCloudflareToken(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		} else if err != nil && s != "" && strings.Contains(err.Error(), s) {
			t.Errorf("the token is in the error: %v", err)
		}
	}
}
