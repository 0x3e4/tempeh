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

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

const (
	testService = "SU1Z0isxPaozGVKXdv0eY" // as in Fastly's docs
	testACL     = "6tUXdegLTf5BCig0zGFrU3"
	fastlyToken = "abcdefghijklmnopqrstuvwxyz012345"
)

type fsItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Subnet  *int   `json:"subnet"`
	Negated string `json:"negated"`
	Comment string `json:"comment"`
}

// fakeFastly is the part of the API tempeh asks, with answers in the form of
// those Fastly's own client was tested against.
type fakeFastly struct {
	*httptest.Server
	mu     sync.Mutex
	acls   string // the ACLs of the active version
	active bool
	room   int
	items  []fsItem
	made   int
	reads  int      // pages of entries
	links  bool     // whether pages have a header Link
	asked  []string // the changes: "create 2"
	answer func(w http.ResponseWriter, r *http.Request) bool
}

func (f *fakeFastly) on() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, it := range f.items {
		s := it.IP
		if it.Subnet != nil {
			s += "/" + strconv.Itoa(*it.Subnet)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (f *fakeFastly) changes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.asked
	f.asked = nil
	return out
}

// change carries a batch out, as a whole or not at all.
func (f *fakeFastly) change(r *http.Request) (int, string) {
	var body struct {
		Entries []struct {
			Op string `json:"op"`
			fsItem
		} `json:"entries"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Entries) == 0 || len(body.Entries) > 1000 {
		return 400, `{"msg":"Bad request","detail":"` + fmt.Sprint(len(body.Entries)) + ` entries"}`
	}
	items := slices.Clone(f.items)
	for _, e := range body.Entries {
		switch e.Op {
		case "create":
			if _, err := netip.ParseAddr(e.IP); err != nil || e.Negated != "0" || e.Comment == "" {
				return 400, `{"msg":"Bad request","detail":"Invalid value for ip: ` + e.IP + `"}`
			}
			f.made++
			e.ID = fmt.Sprintf("entry%017d", f.made)
			items = append(items, e.fsItem)
		case "delete":
			n := len(items)
			if items = slices.DeleteFunc(items, func(it fsItem) bool { return it.ID == e.ID }); len(items) == n {
				return 404, `{"msg":"Record not found","detail":"Couldn't find ACL entry"}`
			}
		default:
			return 400, `{"msg":"Bad request","detail":"op"}`
		}
	}
	if len(items) > f.room {
		return 400, `{"msg":"Bad request","detail":"Exceeding max ACL entries for 8.8.8.8"}`
	}
	f.items = items
	f.asked = append(f.asked, fmt.Sprintf("%s %d", body.Entries[0].Op, len(body.Entries)))
	return 200, `{"status":"ok"}`
}

func newFastly(t *testing.T, items ...fsItem) (*fakeFastly, *Client, List) {
	f := &fakeFastly{acls: `[{"version":"7","service_id":"` + testService + `","deleted_at":null,"name":"office","id":"el55AySbe3XgGVaJ4fNpU6"},` +
		`{"version":"7","service_id":"` + testService + `","deleted_at":null,"name":"Tempeh_blocks","id":"` + testACL + `"}]`, active: true, room: 1000, items: items}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.answer != nil && f.answer(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		service, entries := "/service/"+testService, "/service/"+testService+"/acl/"+testACL+"/entries"
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Header.Get("Fastly-Key") != fastlyToken || r.Header.Get("Authorization") != "":
			w.WriteHeader(401)
			io.WriteString(w, `{"msg":"Provided credentials are missing or invalid"}`)
		case r.Method == "GET" && r.URL.Path == service+"/version":
			fmt.Fprintf(w, `[{"number":6,"active":false,"service_id":"x"},{"number":7,"active":%v},{"number":8,"active":false}]`, f.active)
		case r.Method == "GET" && r.URL.Path == service+"/version/7/acl":
			io.WriteString(w, f.acls)
		case r.Method == "GET" && r.URL.Path == entries:
			f.reads++
			n, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			from := min((page-1)*n, len(f.items))
			to := min(from+n, len(f.items))
			if f.links && len(f.items) > n {
				link := `<https://api.fastly.com` + entries + `?page=1&per_page=100>; rel="first"`
				if to < len(f.items) {
					link += `, <https://api.fastly.com` + entries + `?page=` + strconv.Itoa(page+1) + `&per_page=100>; rel="next"`
				}
				w.Header().Set("Link", link)
			}
			json.NewEncoder(w).Encode(append([]fsItem{}, f.items[from:to]...))
		case r.Method == "PATCH" && r.URL.Path == entries:
			code, body := f.change(r)
			w.WriteHeader(code)
			io.WriteString(w, body)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"msg":"Record not found","detail":"Cannot load service"}`)
		}
	}))
	t.Cleanup(f.Close)
	c := NewClient(nil)
	c.base, c.rest = f.URL, 0
	return f, c, List{CDN: Fastly, Account: testService, ID: testACL, Token: fastlyToken}
}

func myEntry(n int, ip string, bits ...int) fsItem {
	it := fsItem{ID: fmt.Sprintf("old%019d", n), IP: ip, Negated: "0", Comment: Mark{Of: testID, Ban: fmt.Sprintf("%012x", n), Until: t0}.String()}
	if len(bits) > 0 {
		it.Subnet = &bits[0]
	}
	return it
}

func TestFastlyRead(t *testing.T) {
	for _, links := range []bool{false, true} {
		for _, n := range []int{0, 1, 99, 100, 101, 200, 250} {
			f, c, l := newFastly(t)
			f.links = links
			for i := range n {
				f.items = append(f.items, myEntry(i, fmt.Sprintf("8.8.%d.%d", i>>8, i&255)))
			}
			got, err := c.Read(context.Background(), l, nil)
			if err != nil || got.Name != "Tempeh_blocks" || got.Unfit != "" || len(got.Entries) != n || got.Foreign != 0 {
				t.Fatalf("links %v, %d: %+v, %v", links, n, got, err)
			}
			if want := n/fastlyPage + 1; f.reads != want {
				t.Fatalf("links %v, %d: %d pages asked for, want %d", links, n, f.reads, want)
			}
		}
	}
	// Networks, as Fastly keeps them: with the address as it was written.
	_, c, l := newFastly(t, myEntry(1, "8.8.4.7", 24), myEntry(2, "2620:fe::", 48), myEntry(3, "2620:fe::fe"), myEntry(4, "9.9.9.9", 32))
	got, err := c.Read(context.Background(), l, nil)
	if err != nil {
		t.Fatal(err)
	}
	var on []string
	for _, e := range got.Entries {
		on = append(on, e.Prefix.String())
	}
	if want := []string{"8.8.4.0/24", "2620:fe::/48", "2620:fe::fe/128", "9.9.9.9/32"}; !slices.Equal(on, want) || got.Entries[0].Ban != "000000000001" || !got.Entries[0].Until.Equal(t0) {
		t.Fatalf("%q, want %q\n%+v", on, want, got.Entries)
	}
}

// Numbers come as numbers, in quotes, or not at all, as Fastly has given each.
func TestFastlyEntry(t *testing.T) {
	for in, want := range map[string]string{
		`{"ip":"8.8.8.8","subnet":null,"negated":"0"}`: "8.8.8.8/32",
		`{"ip":"8.8.8.8"}`:                               "8.8.8.8/32",
		`{"ip":"8.8.8.8","subnet":"24","negated":0}`:     "8.8.8.0/24",
		`{"ip":"8.8.8.8","subnet":24,"negated":false}`:   "8.8.8.0/24",
		`{"ip":"8.8.8.8","subnet":"","negated":null}`:    "8.8.8.8/32",
		`{"ip":"8.8.8.0","subnet":24,"negated":"1"}`:     "", // lets them in
		`{"ip":"8.8.8.0","subnet":24,"negated":1}`:       "",
		`{"ip":"8.8.8.0","subnet":24,"negated":true}`:    "",
		`{"ip":"8.8.8.0","subnet":24,"negated":"maybe"}`: "",
		`{"ip":"8.8.8.0","subnet":33}`:                   "",
		`{"ip":"8.8.8.0","subnet":-1}`:                   "",
		`{"ip":"8.8.8.0","subnet":"x"}`:                  "",
		`{"ip":"fe80::1%eth0"}`:                          "",
		`{"ip":"example.com"}`:                           "",
	} {
		var e fastlyEntry
		if err := json.Unmarshal([]byte(in), &e); err != nil {
			t.Fatal(in, err)
		}
		p, ok := e.prefix()
		if ok != (want != "") || ok && p.String() != want {
			t.Errorf("%s: %s, %v; want %q", in, p, ok, want)
		}
	}
}

// An entry someone else made, and an exception with tempeh's own mark: in both
// cases the ACL is not tempeh's alone.
func TestFastlyForeign(t *testing.T) {
	not := myEntry(2, "9.9.9.9")
	not.Negated = "1"
	for _, it := range []fsItem{{ID: "x", IP: "9.9.9.9", Negated: "0", Comment: "our office"}, not} {
		_, c, l := newFastly(t, myEntry(1, "8.8.8.8"), it)
		got, err := c.Read(context.Background(), l, nil)
		if err != nil || got.Foreign != 1 || got.Example != "9.9.9.9" || len(got.Entries) != 1 {
			t.Fatalf("%+v, %v", got, err)
		}
	}
}

// An ACL that is not in the active version blocks nobody, and one without
// tempeh in its name may let in who is on it.
func TestFastlyUnfit(t *testing.T) {
	f, c, l := newFastly(t, myEntry(1, "8.8.8.8"))
	for want, set := range map[string]func(){
		"no active version":              func() { f.active = false },
		"not in the active version":      func() { f.acls = `[]` },
		"in the active version of its s": func() { f.acls = strings.ReplaceAll(f.acls, testACL, "7"+testACL[1:]) },
		"does not say that it is for":    func() { f.acls = strings.ReplaceAll(f.acls, "Tempeh_blocks", "allowed") },
	} {
		acls := f.acls
		set()
		// What is on it is read all the same: it may have to go.
		got, err := c.Read(context.Background(), l, nil)
		if err != nil || !strings.Contains(got.Unfit, want) || got.Name == "" || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, %v", want, got, err)
		}
		f.acls, f.active = acls, true
	}
}

func TestFastlyWrite(t *testing.T) {
	f, c, l := newFastly(t, myEntry(1, "8.8.8.8"), myEntry(2, "8.8.4.0", 24))
	ctx := context.Background()
	var entries []Listed
	for _, s := range []string{"9.9.9.9/32", "9.9.8.0/24", "2620:fe::fe/128", "2620:fe::/48"} {
		entries = append(entries, Listed{Prefix: netip.MustParsePrefix(s), Mark: Mark{Of: testID, Ban: "0123456789ab"}})
	}
	if got, err := c.Add(ctx, l, entries); err != nil || got != (Carried{Done: true}) {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, want := f.on(), []string{"2620:fe::/48", "2620:fe::fe", "8.8.4.0/24", "8.8.8.8", "9.9.8.0/24", "9.9.9.9"}; !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
	if got, err := c.Read(ctx, l, nil); err != nil || len(got.Entries) != 6 || got.Foreign != 0 {
		t.Fatalf("what it wrote is not its own: %+v, %v", got, err)
	}
	if got, err := c.Remove(ctx, l, []string{f.items[0].ID, f.items[1].ID}); err != nil || !got.Done || len(f.items) != 4 {
		t.Fatalf("%+v, %v, %d left", got, err, len(f.items))
	}
	// A yes that does not say so leaves it to the next look.
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { io.WriteString(w, `{}`); return true }
	if got, err := c.Add(ctx, l, entries); err != nil || got.Done || got.Op != "" {
		t.Fatalf("%+v, %v", got, err)
	}
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { io.WriteString(w, `<html>`); return true }
	var a *APIError
	if _, err := c.Add(ctx, l, entries); err == nil || errors.As(err, &a) {
		t.Fatalf("%v", err)
	}
}

// What an answer that is no yes says: what it means, never the token, and of a
// change no address.
func TestFastlyErrors(t *testing.T) {
	f, c, l := newFastly(t)
	at := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		status           int
		body, read, edit string
		throttled, full  bool
	}{
		{401, `{"msg":"Provided credentials are missing or invalid"}`, "global:read", "scope global", false, false},
		{403, `{"msg":"You are not authorized to perform this action ` + fastlyToken + `"}`, "global:read", "scope global", false, false},
		{404, `{"msg":"Record not found","detail":"Cannot load service"}`, "service_id, acl_id", "is not there any more", false, false},
		{429, `{"msg":"Too many requests"}`, "too many requests", "1000 in an hour", true, false},
		{400, `{"msg":"Bad request","detail":"Exceeding max ACL entries"}`, "answered 400", "no more entries", false, true},
		{400, `{"errors":[{"title":"Bad","detail":"8.8.8.8 is there already"}]}`, "answered 400: Bad 8.8.8.8", "Fastly answered 400", false, false},
		{503, `<html>`, "answered 503", "answered 503", false, false},
		{302, ``, "answered 302", "answered 302", false, false},
	} {
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Date", at.Format(http.TimeFormat))
			w.Header().Set("Fastly-RateLimit-Reset", strconv.FormatInt(at.Add(25*time.Minute).Unix(), 10))
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(tc.status)
			io.WriteString(w, tc.body)
			return true
		}
		_, rerr := c.Read(context.Background(), l, nil)
		_, werr := c.Add(context.Background(), l, []Listed{{Prefix: netip.MustParsePrefix("8.8.8.8/32")}})
		var r, w *APIError
		if !errors.As(rerr, &r) || !errors.As(werr, &w) || r.Write || !w.Write {
			t.Fatalf("%d: %v, %v", tc.status, rerr, werr)
		}
		if !strings.Contains(r.Error(), tc.read) || !strings.Contains(w.Error(), tc.edit) {
			t.Errorf("%d: %q, %q; want %q, %q", tc.status, r, w, tc.read, tc.edit)
		}
		if strings.Contains(w.Error(), "8.8.8.8") || strings.Contains(r.Error()+w.Error()+w.Detail, fastlyToken) {
			t.Errorf("%d says too much: %q, %q", tc.status, r, w)
		}
		wait := time.Duration(0)
		if tc.throttled {
			wait = 25 * time.Minute // by Fastly's clock, whatever this one says
		}
		if w.Throttled() != tc.throttled || w.Full() != tc.full || w.Retry != wait {
			t.Errorf("%d: throttled %v, full %v, again in %s", tc.status, w.Throttled(), w.Full(), w.Retry)
		}
	}
}

// Pages that go round, and an ACL larger than tempeh ever makes one, end.
func TestFastlyEndless(t *testing.T) {
	f, c, l := newFastly(t)
	page := func(from int) string {
		var items []fsItem
		for i := range fastlyPage {
			items = append(items, myEntry(from+i, "8.8.8.8"))
		}
		b, _ := json.Marshal(items)
		return string(b)
	}
	n := 0
	for want, next := range map[string]func() int{"round in circles": func() int { return 0 }, errTooMany.Error(): func() int { return n * fastlyPage }} {
		n = 0
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/entries") {
				return false
			}
			io.WriteString(w, page(next()))
			n++
			return true
		}
		got, err := c.Read(context.Background(), l, nil)
		if err == nil || !strings.Contains(err.Error(), want) || got == nil {
			t.Errorf("want %q: %v after %d pages", want, err, n)
		}
	}
}

func TestCheckFastlyToken(t *testing.T) {
	for s, ok := range map[string]bool{fastlyToken: true, "": false, "short": false, fastlyToken + "\n" + fastlyToken: false, "Fastly-Key: " + fastlyToken: false} {
		if err := CheckFastlyToken(s); (err == nil) != ok || err != nil && s != "" && strings.Contains(err.Error(), s) {
			t.Errorf("%q: %v", s, err)
		}
	}
	for s, ok := range map[string]bool{testService: true, testACL: true, "": false, "tempeh_blocks": false, "../../tokens/self": false} {
		if FastlyID(s) != ok {
			t.Errorf("%q: %v", s, !ok)
		}
	}
}

// The worker that leads keeps an ACL as it does a list at Cloudflare.
func TestFastlyKept(t *testing.T) {
	f, c, l := newFastly(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "create 2")
	wantOnList(t, b, "8.8.8.8 yes", "8.8.4.4 yes")
	if r := b.Report(false); r.Provider != Fastly || r.Look.CDN != Fastly || r.Look.List != "Tempeh_blocks" || r.Open != nil || r.Adds.Last.IsZero() {
		t.Fatalf("%+v %+v", r, r.Look)
	}
	for _, w := range []*worker{a, b} {
		w.set(w.bans.list[:1]...)
	}
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "delete 1")
	if on := f.on(); !slices.Equal(on, []string{"8.8.8.8"}) {
		t.Fatalf("%q", on)
	}
	// Off, it is emptied, and forgotten.
	if ls := a.Lists.Lists(); !slices.Equal(ls, []state.EdgeList{{CDN: Fastly, Account: testService, List: testACL}}) {
		t.Fatalf("%+v", ls)
	}
	a.opt.Mode, b.opt.Mode = ModeOff, ModeOff
	run(30*time.Minute, a, b)
	if on, ls := f.on(), a.Lists.Lists(); len(on)+len(ls) != 0 {
		t.Fatalf("%q %+v\n%s", on, ls, a.log)
	}
}

// Fastly's limit counts the account's changes by the hour: tempeh waits until it
// is over, and takes off first what is to go.
func TestFastlyThrottled(t *testing.T) {
	f, c, l := newFastly(t)
	w := keeping(t, c, l, nil)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "create 2")
	w.set(append(slices.Clone(w.bans.list[1:]), ban(3, "9.9.9.9", "", time.Hour))...)
	tries := 0
	f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "PATCH" {
			return false
		}
		tries++
		rw.Header().Set("Date", w.now.UTC().Format(http.TimeFormat))
		rw.Header().Set("Fastly-RateLimit-Reset", strconv.FormatInt(w.now.Add(40*time.Minute).Unix(), 10))
		rw.WriteHeader(429)
		return true
	}
	run(39*time.Minute, w)
	r := w.Report(false)
	if tries != 1 || r.Removals.Error == "" || r.Look.Overdue != 1 {
		t.Fatalf("%d tries: %+v %+v", tries, r.Removals, r.Look)
	}
	if !slices.ContainsFunc(w.told, func(ev notify.Event) bool { return strings.Contains(strings.Join(ev.Lines, " "), "the list at Fastly") }) {
		t.Fatalf("told %+v", w.told)
	}
	f.answer = nil
	run(10*time.Minute, w)
	wantChanges(t, f, w, "delete 1", "create 1")
}

// An ACL that is full takes no more; what is on it still goes.
func TestFastlyFull(t *testing.T) {
	f, c, l := newFastly(t)
	f.room = 2
	w := keeping(t, c, l, nil)
	run(3*time.Minute, w)
	w.set(append(slices.Clone(w.bans.list), ban(3, "9.9.9.9", "", time.Hour))...)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "create 2")
	if r := w.Report(false); !strings.Contains(r.Adds.Error, "no more entries") || r.Removals.Error != "" {
		t.Fatalf("%+v", r.Adds)
	}
	w.set(w.bans.list[1:]...)
	run(5*time.Minute, w)
	wantChanges(t, f, w, "delete 1", "create 1")
}

// Bans on a list at another CDN, or of another service, than is named now
// cannot be taken off: a person is told, once.
func TestFastlyMoved(t *testing.T) {
	_, c, l := newFastly(t)
	for want, was := range map[string]state.EdgeList{
		"another CDN now":     {CDN: Cloudflare, Account: testAccount, List: testList},
		"another service now": {CDN: Fastly, Account: "7" + testService[1:], List: testACL},
	} {
		w := keeping(t, c, l, nil)
		if err := w.Lists.Keep(was); err != nil {
			t.Fatal(err)
		}
		run(3*time.Minute, w)
		if ls := w.Lists.Lists(); len(ls) != 1 || ls[0].Account != testService {
			t.Fatalf("%+v", ls)
		}
		if len(w.told) != 1 || !strings.Contains(strings.Join(w.told[0].Lines, " "), want) || !strings.Contains(strings.Join(w.told[0].Lines, " "), "at "+NameOf(was.CDN)) {
			t.Fatalf("told %+v, want %q", w.told, want)
		}
	}
}

func fastlyMissing(w http.ResponseWriter) {
	w.WriteHeader(404)
	io.WriteString(w, `{"msg":"Record not found","detail":"Cannot load service"}`)
}

// To a token that may not see the service, it is not there. That says nothing
// about the ACL: it is not forgotten, a person is told, and it is emptied
// once the token is right.
func TestFastlyUnseen(t *testing.T) {
	const other = "ZZZdefghijklmnopqrstuvwxyz012345"
	for name, set := range map[string]func(*worker){
		"off":     func(w *worker) { w.opt.Mode = ModeOff },
		"another": func(w *worker) { w.opt.List.ID = "7" + testACL[1:] },
	} {
		f, c, l := newFastly(t)
		w := keeping(t, c, l, nil)
		run(3*time.Minute, w)
		wantChanges(t, f, w, "create 2")
		f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
			if r.Header.Get("Fastly-Key") == fastlyToken {
				return false
			}
			fastlyMissing(rw)
			return true
		}
		set(w)
		w.opt.List.Token = other
		run(2*time.Hour, w)
		r := w.Report(false)
		if len(w.Lists.Lists()) != 1 || len(r.Old) != 1 || r.Old[0].Entries != 2 || r.Old[0].Error == "" || len(w.told) == 0 {
			t.Fatalf("%s: lists %+v, %+v, told %+v\n%s", name, w.Lists.Lists(), r.Old, w.told, w.log)
		}
		w.opt.List.Token = fastlyToken
		run(30*time.Minute, w)
		if on := f.on(); len(on) != 0 {
			t.Fatalf("%s: with the right token %q\n%s", name, on, w.log)
		}
	}
	// An ACL that is gone from a service the token sees is gone.
	f, c, l := newFastly(t)
	w := keeping(t, c, l, nil)
	run(3*time.Minute, w)
	f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/entries") {
			return false
		}
		fastlyMissing(rw)
		return true
	}
	w.opt.Mode = ModeOff
	run(3*time.Minute, w)
	if ls := w.Lists.Lists(); len(ls) != 0 {
		t.Fatalf("%+v\n%s", ls, w.log)
	}
}

// A worker that takes over while the service cannot be seen knows of the
// entries from the one before, and says so.
func TestFastlyUnseenNext(t *testing.T) {
	f, c, l := newFastly(t)
	shared := &memShared{}
	a := keeping(t, c, l, shared.link())
	run(3*time.Minute, a)
	a.yield()
	b := keeping(t, c, l, shared.link())
	b.Lists, b.now, b.Node = a.Lists, a.now, "b"
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { fastlyMissing(w); return true }
	run(3*time.Minute, b)
	if r := b.Report(false); r.Look.Entries != 2 || !r.Look.Blind || r.Look.Error == "" {
		t.Fatalf("%+v", r.Look)
	}
}

// pages answers the reading of the entries with these, page by page.
func (f *fakeFastly) pages(pages func(try int) [][]fsItem) {
	try := 0
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/entries") {
			return false
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == 1 {
			try++
		}
		out := []fsItem{}
		if ps := pages(try); page <= len(ps) {
			out = append(out, ps[page-1]...)
		}
		json.NewEncoder(w).Encode(out)
		return true
	}
}

// An entry that comes twice has pushed another one out of sight: that is no
// reading to go by, and is made again.
func TestFastlyShifted(t *testing.T) {
	f, c, l := newFastly(t)
	var items []fsItem
	for i := range 150 {
		items = append(items, myEntry(i, fmt.Sprintf("8.8.%d.%d", i>>8, i&255)))
	}
	whole := [][]fsItem{items[:100], items[100:]}
	shifted := [][]fsItem{items[:100], append(slices.Clone(items[99:100]), items[100:149]...)}
	f.pages(func(try int) [][]fsItem {
		if try == 1 {
			return shifted
		}
		return whole
	})
	if got, err := c.Read(context.Background(), l, nil); err != nil || len(got.Entries) != 150 {
		t.Fatalf("%d, %v", len(got.Entries), err)
	}
	tries := 0
	f.pages(func(try int) [][]fsItem { tries = try; return shifted })
	if got, err := c.Read(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "changed while") || len(got.Entries) != 149 || tries != pageTries {
		t.Fatalf("%v after %d tries", err, tries)
	}
}

// A page with less than was asked for is the last one only if no link says
// that there is another.
func TestFastlySmallPages(t *testing.T) {
	f, c, l := newFastly(t)
	var items []fsItem
	for i := range 50 {
		items = append(items, myEntry(i, fmt.Sprintf("8.8.8.%d", i)))
	}
	f.pages(func(int) [][]fsItem { return [][]fsItem{items[:20], items[20:40], items[40:]} })
	inner := f.answer
	for _, next := range []string{`rel="next"`, `rel=next`} {
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if page := r.URL.Query().Get("page"); page == "1" || page == "2" {
				w.Header().Set("Link", `<https://api.fastly.com/x>; `+next)
			}
			return inner(w, r)
		}
		if got, err := c.Read(context.Background(), l, nil); err != nil || len(got.Entries) != 50 {
			t.Fatalf("%s: %+v, %v", next, got, err)
		}
	}
}

// Where the ACL is in the service only matters for what is put on it: one
// whose ban was lifted goes though Fastly does not say.
func TestFastlyNameless(t *testing.T) {
	for _, path := range []string{"/version", "/version/7/acl"} {
		for want, answers := range map[string]int{"at once": 1, "without it": 1 << 30} {
			f, c, l := newFastly(t)
			w := keeping(t, c, l, nil)
			run(3*time.Minute, w)
			wantChanges(t, f, w, "create 2")
			w.set(w.bans.list[0], ban(3, "9.9.9.9", "", time.Hour))
			f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/service/"+testService+path || answers == 0 {
					return false
				}
				answers--
				rw.WriteHeader(503)
				return true
			}
			run(2*time.Minute, w)
			if on := f.on(); slices.Contains(on, "8.8.4.4") || slices.Contains(on, "9.9.9.9") != (want == "at once") {
				t.Errorf("%s, %s: %q\n%s", path, want, on, w.log)
			}
			if r := w.Report(false); want == "without it" && (!strings.Contains(r.Look.Error, "503") || r.Look.List != "Tempeh_blocks" || r.Look.Entries != 1) {
				t.Errorf("%s: %+v", path, r.Look)
			}
		}
	}
	// Nothing is known if nothing can be read. That the ACL is not there does
	// not count then either: the service may not be, for this token.
	f, c, l := newFastly(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/entries") {
			fastlyMissing(w)
		} else {
			w.WriteHeader(503)
		}
		return true
	}
	var a *APIError
	if _, err := c.Read(context.Background(), l, nil); !errors.As(err, &a) || a.Status != 404 || a.Gone {
		t.Fatalf("%+v", err)
	}
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(503); return true }
	if got, err := c.Read(context.Background(), l, nil); err == nil || got != nil {
		t.Fatalf("%+v, %v", got, err)
	}
}

// A change whose answer is lost may have been made: the next look tells.
func TestFastlyLost(t *testing.T) {
	f, c, l := newFastly(t)
	w := keeping(t, c, l, nil)
	lost := 0
	f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "PATCH" || lost > 1 {
			return false
		}
		if lost++; lost == 2 {
			f.change(r) // carried out all the same
		}
		panic(http.ErrAbortHandler)
	}
	run(20*time.Minute, w)
	if on := f.on(); lost != 2 || !slices.Equal(on, []string{"8.8.4.4", "8.8.8.8"}) {
		t.Fatalf("%d lost, %q\n%s", lost, on, w.log)
	}
	wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes")
}

// Whether Fastly carries a batch out in part when it says no is not known, so
// the list is read again.
func TestFastlyHalf(t *testing.T) {
	f, c, l := newFastly(t)
	w := keeping(t, c, l, nil)
	f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "PATCH" {
			return false
		}
		f.items = append(f.items, myEntry(1, "8.8.8.8"))
		f.items[0].Comment = strings.Replace(f.items[0].Comment, testID, w.Lists.IDs()[0], 1)
		f.answer = nil
		rw.WriteHeader(400)
		io.WriteString(rw, `{"msg":"Bad request","detail":"x"}`)
		return true
	}
	until(t, 5*time.Minute, func() bool { return len(f.on()) > 0 }, w)
	w.set()
	run(3*time.Minute, w)
	if on := f.on(); len(on) != 0 {
		t.Fatalf("%q\n%s", on, w.log)
	}
}
