package edgepush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testList    = "fedcba9876543210fedcba9876543210"
	testToken   = "cfut_abcdefghijklmnopqrstuvwxyz0123456789"
	testID      = "1a2b3c4d" // this tempeh's mark
)

type cfItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment,omitempty"`
}

// fakeCloudflare is the part of the API tempeh asks.
type fakeCloudflare struct {
	*httptest.Server
	mu     sync.Mutex
	kind   string
	about  string // the list's description
	list   string // its id
	items  []cfItem
	made   int                                               // ids given
	reads  int                                               // of the items, page by page
	asked  []string                                          // the changes: "POST 2"
	slow   int                                               // a change is over at the slow-th question after the first; until then the list is as before
	fails  string                                            // the error every change ends with
	lies   bool                                              // every change is over at once, and nothing was done
	ops    map[string]*fakeOp                                // by id
	answer func(w http.ResponseWriter, r *http.Request) bool // true: it answered
}

type fakeOp struct {
	left  int
	apply func()
	err   string
}

// goOn is what time does to a change that is under way.
func (op *fakeOp) goOn() {
	if op.left > 0 {
		if op.left--; op.left == 0 {
			op.apply()
		}
	}
}

// changes are those asked for since the last call.
func (f *fakeCloudflare) changes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.asked
	f.asked = nil
	return out
}

// on is what the list holds, sorted.
func (f *fakeCloudflare) on() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, it := range f.items {
		out = append(out, it.IP)
	}
	slices.Sort(out)
	return out
}

// change does as Cloudflare does with one: refused as a whole for one bad
// item, otherwise carried out by an operation.
func (f *fakeCloudflare) change(r *http.Request) (code int, body map[string]any) {
	refuse := func(status, code int, msg string) (int, map[string]any) {
		return status, map[string]any{"success": false, "errors": []any{map[string]any{"code": code, "message": msg}}}
	}
	for _, op := range f.ops {
		if op.left > 0 {
			op.goOn()
			return refuse(429, codeThrottled, "there is a pending operation")
		}
	}
	var apply func()
	n := 0
	if r.Method == "POST" {
		var items []cfItem
		if err := json.NewDecoder(r.Body).Decode(&items); err != nil {
			return refuse(400, 1, err.Error())
		}
		seen := map[string]bool{}
		for _, it := range items {
			p, err := prefixOf(it.IP)
			if err != nil || seen[it.IP] || it.Comment == "" || p.IsSingleIP() == strings.Contains(it.IP, "/") {
				return refuse(400, 10028, it.IP+" is not a valid value for ip")
			}
			seen[it.IP] = true
		}
		n = len(items)
		apply = func() {
			for _, it := range items {
				if i := slices.IndexFunc(f.items, func(o cfItem) bool { return o.IP == it.IP }); i >= 0 {
					f.items[i].Comment = it.Comment
					continue
				}
				f.made++
				it.ID = fmt.Sprintf("%032x", 0xf0000000+f.made)
				f.items = append(f.items, it)
			}
		}
	} else {
		var body struct{ Items []cfItem }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return refuse(400, 1, err.Error())
		}
		n = len(body.Items)
		apply = func() {
			f.items = slices.DeleteFunc(f.items, func(it cfItem) bool {
				return slices.ContainsFunc(body.Items, func(o cfItem) bool { return o.ID == it.ID })
			})
		}
	}
	f.asked = append(f.asked, fmt.Sprintf("%s %d", r.Method, n))
	if f.fails != "" || f.lies {
		apply = func() {}
	}
	op := &fakeOp{left: f.slow, apply: apply, err: f.fails}
	if op.left == 0 {
		apply()
	}
	id := fmt.Sprintf("%032x", 0xabc000+len(f.ops))
	f.ops[id] = op
	return 201, map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"operation_id": id}}
}

func (f *fakeCloudflare) operation(id string) (code int, body map[string]any) {
	op := f.ops[id]
	if op == nil {
		return 404, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10001, "message": "could not find operation"}}}
	}
	status := map[string]any{"id": id, "status": "pending"}
	op.goOn()
	if op.left == 0 {
		if status["status"] = "completed"; op.err != "" {
			status["status"], status["error"] = "failed", op.err
		}
	}
	return 200, map[string]any{"success": true, "result": status}
}

func newFake(t *testing.T, items ...cfItem) (*fakeCloudflare, *Client, List) {
	f := &fakeCloudflare{kind: "ip", items: items, list: testList, ops: map[string]*fakeOp{}}
	path := "/accounts/" + testAccount + "/rules/lists/"
	reply := func(w http.ResponseWriter, code int, body map[string]any) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(body)
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.answer != nil && f.answer(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if op, ok := strings.CutPrefix(r.URL.Path, path+"bulk_operations/"); ok && r.Method == "GET" && r.Header.Get("Authorization") == "Bearer "+testToken {
			code, body := f.operation(op)
			reply(w, code, body)
			return
		}
		switch path := path + f.list; {
		case r.Header.Get("Authorization") != "Bearer "+testToken:
			reply(w, 403, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "Authentication error"}}})
		case r.URL.Path == path && r.Method == "GET":
			reply(w, 200, map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"id": f.list, "name": "tempeh_blocks", "description": f.about, "kind": f.kind, "num_items": len(f.items)}})
		case r.URL.Path == path+"/items" && (r.Method == "POST" || r.Method == "DELETE"):
			code, body := f.change(r)
			reply(w, code, body)
		case r.URL.Path == path+"/items" && r.Method == "GET":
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
	c.base, c.rest = f.URL, 0
	return f, c, List{CDN: Cloudflare, Account: testAccount, ID: testList, Token: testToken}
}

// mine is an entry of tempeh's.
func mine(n int, ip string) cfItem {
	return cfItem{ID: fmt.Sprintf("%032x", n), IP: ip, Comment: Mark{Of: testID, Ban: fmt.Sprintf("%012x", n), Until: t0}.String()}
}

func TestCloudflareRead(t *testing.T) {
	f, c, l := newFake(t)
	for i := range 1203 {
		f.items = append(f.items, mine(i, fmt.Sprintf("8.8.%d.%d", i>>8, i&255)))
	}
	f.items[0].IP = "8.8.0.0/32" // as the API's example shows a single address
	f.items[1].IP = "2001:4860::/32"
	got, err := c.Read(context.Background(), l, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "tempeh_blocks" || got.Unfit != "" || len(got.Entries) != 1203 || got.Foreign != 0 || f.reads != 3 {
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

// A list with an entry someone else made is read to its end all the same:
// tempeh's own entries on it are to go when their time comes.
func TestCloudflareForeign(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"), cfItem{ID: "x", IP: "9.9.9.9", Comment: "our office"})
	for i := range 2000 {
		f.items = append(f.items, mine(i, "8.8.8.8"))
	}
	got, err := c.Read(context.Background(), l, nil)
	if err != nil || got.Foreign != 1 || got.Example != "9.9.9.9" || len(got.Entries) != 2001 || f.reads != 5 {
		t.Fatalf("%d foreign, %d of tempeh's, %v, %d pages", got.Foreign, len(got.Entries), err, f.reads)
	}
}

// A page that fails is asked for again. One that goes on failing leaves what
// was read before it.
func TestCloudflareBrokenPage(t *testing.T) {
	f, c, l := newFake(t)
	for i := range 1200 {
		f.items = append(f.items, mine(i, fmt.Sprintf("8.8.%d.%d", i>>8, i&255)))
	}
	left, tries := 0, 0
	code := 502
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("cursor") != "500" {
			return false
		}
		if tries++; left > 0 {
			left--
			w.WriteHeader(code)
			return true
		}
		return false
	}
	for _, x := range []struct{ code, left, tries, entries int }{{502, 2, 3, 1200}, {502, 9, 3, 500}, {429, 9, 1, 500}} {
		code, left, tries = x.code, x.left, 0
		got, err := c.Read(context.Background(), l, nil)
		if got == nil || (err == nil) != (x.entries == 1200) || len(got.Entries) != x.entries || tries != x.tries {
			t.Fatalf("%+v: %v after %d tries", x, err, tries)
		}
	}
	// The list says that there is more than came.
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/items") {
			return false
		}
		io.WriteString(w, `{"success":true,"result":{"name":"tempeh_blocks","kind":"ip","num_items":1201}}`)
		return true
	}
	if got, err := c.Read(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "only 1200 of the 1201") || len(got.Entries) != 1200 {
		t.Fatalf("%v", err)
	}
}

func TestUnfit(t *testing.T) {
	for in, want := range map[string]string{"tempeh_blocks|": "", "blocks|bans of Tempeh": "", "office|": "write tempeh into its description", "|": "write tempeh",
		"tempeh_crowdsec|": "once a day", "tempeh|in place of CrowdSec's": "once a day"} {
		name, about, _ := strings.Cut(in, "|")
		if got := unfit(name, about); !strings.Contains(got, want) || (want == "") != (got == "") {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestCloudflareWrite(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"), mine(2, "8.8.4.0/24"))
	ctx := context.Background()
	m := Mark{Of: testID, Ban: "0123456789ab"}
	var entries []Listed
	for _, s := range []string{"9.9.9.9/32", "9.9.8.0/24", "2620:fe::fe/128", "2620:fe::/48", "8.8.8.8/32"} {
		entries = append(entries, Listed{Prefix: netip.MustParsePrefix(s), Mark: m})
	}
	op, err := addOp(c)(ctx, l, entries)
	if err != nil || !CloudflareID(op) {
		t.Fatalf("%q, %v", op, err)
	}
	if done, err := c.Operation(ctx, l, op); !done || err != nil {
		t.Fatal(done, err)
	}
	if got, want := f.on(), []string{"2620:fe::/48", "2620:fe::fe", "8.8.4.0/24", "8.8.8.8", "9.9.8.0/24", "9.9.9.9"}; !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
	if gone, err := c.Remove(ctx, l, []string{f.items[0].ID, f.items[1].ID}); err != nil || gone.Op == "" || len(f.items) != 4 {
		t.Fatalf("%+v, %v, %d left", gone, err, len(f.items))
	}
	// One that ends badly, one not over yet, and one long forgotten.
	f.fails = "This list is at the maximum number of items"
	op, _ = addOp(c)(ctx, l, entries)
	var a *APIError
	if done, err := c.Operation(ctx, l, op); !done || !errors.As(err, &a) || !a.Full() || a.Throttled() {
		t.Fatal(done, err)
	}
	f.fails, f.slow = "", 2
	op, _ = addOp(c)(ctx, l, entries)
	for i, want := range []bool{false, true, true} {
		if done, err := c.Operation(ctx, l, op); done != want || err != nil {
			t.Fatal(i, done, err)
		}
	}
	if done, err := c.Operation(ctx, l, strings.Repeat("0", 32)); !done || err != nil {
		t.Fatal(done, err)
	}
	// An answer without an operation, or with one that is no id, is a yes that
	// says nothing more.
	for _, body := range []string{`{"success":true,"result":{}}`, `{"success":true,"result":null}`, `{"success":true,"result":{"operation_id":"../../zones"}}`} {
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool { io.WriteString(w, body); return true }
		if op, err := addOp(c)(ctx, l, entries); op != "" || err != nil {
			t.Fatalf("%s: %q, %v", body, op, err)
		}
	}
}

// What a change that was refused says: what it means, and no address.
func TestCloudflareWriteErrors(t *testing.T) {
	f, c, l := newFake(t)
	for body, want := range map[string]string{
		`429 {"success":false,"errors":[{"code":10040,"message":"you have been ratelimited"}]}`:           "throttles changes",
		`200 {"success":false,"errors":[{"code":10040,"message":"you have been ratelimited"}]}`:           "throttles changes",
		`400 {"success":false,"errors":[{"code":971,"message":"Please wait"}]}`:                           "throttles changes",
		`400 {"success":false,"errors":[{"code":10020,"message":"maximum number of items for 8.8.8.8"}]}`: "no room|room for no more",
		`403 {"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`:                "Account Filter Lists: Edit",
		`400 {"success":false,"errors":[{"code":10028,"message":"8.8.8.8 is not a valid value for ip"}]}`: "Cloudflare answered 400 (code 10028)",
	} {
		code, text, _ := strings.Cut(body, " ")
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			n, _ := strconv.Atoi(code)
			w.WriteHeader(n)
			io.WriteString(w, text)
			return true
		}
		_, err := c.Add(context.Background(), l, []Listed{{Prefix: netip.MustParsePrefix("8.8.8.8/32")}})
		if _, alt, ok := strings.Cut(want, "|"); ok {
			want = alt
		}
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "8.8.8.8") {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
		var a *APIError
		if !errors.As(err, &a) || a.Detail == "" {
			t.Errorf("%s: what the API said is lost", body)
		}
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
				l.ID = c.list
			}
			_, err := client.Read(context.Background(), l, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), l.Token) {
				t.Fatalf("%v; want %q, and never the token", err, c.want)
			}
		})
	}
	f, client, l := newFake(t)
	f.Close()
	if _, err := client.Read(context.Background(), l, nil); err == nil || !strings.HasPrefix(err.Error(), "Cloudflare's API was not reached: ") || strings.Contains(err.Error(), testAccount) {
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
	if _, err := client.Read(context.Background(), l, nil); err == nil || n != maxListed/cloudflarePage+1 {
		t.Fatalf("%v after %d pages", err, n)
	}
}

// Nor is one whose pages hold more than was asked for, whatever it says of
// itself.
func TestCloudflareOverfull(t *testing.T) {
	f, client, l := newFake(t)
	const each = 20000
	page := `{"success":true,"result":[` + strings.TrimSuffix(strings.Repeat(`{"ip":"8.8.8.8","comment":"tempeh 1a2b3c4d ban 0123456789ab until lifted"},`, each), ",") + `]`
	n := 0
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/items") {
			return false
		}
		n++
		fmt.Fprintf(w, `%s,"result_info":{"cursors":{"after":"%d"}}}`, page, n)
		return true
	}
	if _, err := client.Read(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "more entries than") || n != maxListed/each+1 {
		t.Fatalf("%v after %d pages", err, n)
	}
}

func TestMark(t *testing.T) {
	for _, m := range []Mark{{Of: testID, Ban: "0123456789ab", Until: t0}, {Of: testID, Ban: "0123456789ab"}} {
		got, ok := ParseMark(m.String())
		if !ok || got.Of != testID || got.Ban != m.Ban || !got.Until.Equal(m.Until) {
			t.Fatalf("%q: %+v, %v", m, got, ok)
		}
	}
	if s := (Mark{Of: testID, Ban: "0123456789ab", Until: t0.In(time.FixedZone("", 3600))}).String(); s != "tempeh 1a2b3c4d ban 0123456789ab until 2027-01-02T12:00:00Z" {
		t.Fatal(s)
	}
	for _, s := range []string{"", "tempeh", "our office", "tempeh 1a2b3c4d ban 0123456789ab until 2027-13-02T12:00:00Z", "tempeh 1a2b3c4d ban 0123456789AB until lifted",
		"tempeh ban 0123456789ab until lifted", "tempeh 1A2B3C4D ban 0123456789ab until lifted", "tempeh 1a2b3c4d ban 0123456789ab until lifted ",
		"x tempeh 1a2b3c4d ban 0123456789ab until lifted", "tempeh 1a2b3c4d ban 0123456789ab until lifted\n"} {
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

// addOp is Add, with the id of what is under way after it.
func addOp(c *Client) func(context.Context, List, []Listed) (string, error) {
	return func(ctx context.Context, l List, entries []Listed) (string, error) {
		got, err := c.Add(ctx, l, entries)
		if got.Done {
			return "done", err
		}
		return got.Op, err
	}
}
