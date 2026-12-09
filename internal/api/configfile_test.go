package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// withConfigFile makes the API write into the test's tempeh.yaml and take
// it up on reload, as run.go does; it returns the file's path.
func withConfigFile(t *testing.T, e *env) string {
	t.Helper()
	path := filepath.Join(e.dir, "tempeh.yaml")
	var cur atomic.Pointer[config.Config]
	cfg := e.a.Config()
	cur.Store(cfg)
	e.a.Config = cur.Load
	e.a.Reload = func() (*config.Diagnostics, error) {
		fresh, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		// What the test set on the dashboard stays.
		fresh.Dashboard = cur.Load().Dashboard
		rs, d := fresh.BuildRules(e.a.Modes.All(), e.a.Exceptions.List())
		e.a.Edge.Engine.Swap(rs)
		e.a.Edge.SetLimits(fresh)
		e.a.Edge.Feeds.Update(fresh.Feeds.Lists)
		cur.Store(fresh)
		e.a.Edge.Notifier.Configure(NotifyOptions(fresh, e.a.Secrets.Values()))
		e.a.Edge.Reporter.Configure(ReportOptions(fresh, e.a.Secrets.Values())) // nil-safe
		return d, nil
	}
	e.a.ConfigFile = &confedit.Writer{Path: path, History: filepath.Join(e.dir, "config-history"),
		Validate: func(p string) error { _, err := config.Load(p); return err }}
	return path
}

func fileHas(t *testing.T, path, want string) {
	t.Helper()
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), want) {
		t.Errorf("tempeh.yaml lacks %q:\n%s", want, b)
	}
}

func fileLacks(t *testing.T, path, unwanted string) {
	t.Helper()
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), unwanted) {
		t.Errorf("tempeh.yaml still has %q:\n%s", unwanted, b)
	}
}

// With a file tempeh may write, the dashboard's hosts, routes, bot rules
// and rule modes go into it, and the file's own can be changed there.
func TestConfigFileWrites(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	withAudit(t, e)
	c := dashboardActions(t, e)
	do := func(method, p, body string) int {
		code, b := c.do(method, p, body, nil)
		if code >= 400 {
			t.Logf("%s %s: %d %s", method, p, code, b)
		}
		return code
	}

	if code := do("POST", "/api/hosts", `{"names":["shop.example.com","Blog.Example.com"]}`); code != 200 {
		t.Fatalf("hosts: %d", code)
	}
	fileHas(t, path, "hosts:\n  - shop.example.com\n  - blog.example.com\n")
	if len(e.a.Edge.Hosts.List()) != 0 {
		t.Errorf("hosts kept in the data directory too: %v", e.a.Edge.Hosts.List())
	}
	if !e.a.Edge.Serves("blog.example.com") {
		t.Error("the host written is not served")
	}
	if code := do("DELETE", "/api/hosts/shop.example.com", ""); code != 204 {
		t.Fatalf("remove a host of the file: %d", code)
	}
	fileLacks(t, path, "shop.example.com")

	if code := do("POST", "/api/routes", `{"host":"api.example.com","upstream":"http://192.0.2.10:8080","send_host":"upstream"}`); code != 200 {
		t.Fatalf("route: %d", code)
	}
	fileHas(t, path, "routes:\n  api.example.com:\n    guarded: true\n    host: upstream\n    upstream: http://192.0.2.10:8080\n")
	fileHas(t, path, "  - api.example.com\n") // and its host is served
	// A simple route is the dashboard's to replace, and to take out.
	if code := do("POST", "/api/routes", `{"host":"api.example.com","upstream":"http://192.0.2.11:8080"}`); code != 200 {
		t.Fatalf("replace the route: %d", code)
	}
	fileHas(t, path, "  api.example.com:\n    guarded: true\n    upstream: http://192.0.2.11:8080\n")
	if code := do("DELETE", "/api/routes/api.example.com", ""); code != 204 {
		t.Fatalf("remove the route: %d", code)
	}
	fileLacks(t, path, "192.0.2.11")

	if code := do("PUT", "/api/bots/ai_crawler", `{"action":"challenge"}`); code != 200 {
		t.Fatalf("bot rule: %d", code)
	}
	fileHas(t, path, "bots:\n  categories:\n    ai_crawler: challenge\n")
	if r, ok := e.a.Edge.BotRule("ai_crawler"); !ok || r.Action != "challenge" || r.By != "tempeh.yaml" {
		t.Errorf("the rule in effect: %+v %v", r, ok)
	}
	var bots BotsReport
	_, b := c.do("GET", "/api/bots", "", nil)
	json.Unmarshal([]byte(b), &bots)
	if len(bots.Rules) != 1 || bots.Rules[0].By != "tempeh.yaml" {
		t.Errorf("listed: %+v", bots.Rules)
	}
	if code := do("DELETE", "/api/bots/ai_crawler", ""); code != 200 {
		t.Fatalf("remove the bot rule: %d", code)
	}
	if _, ok := e.a.Edge.BotRule("ai_crawler"); ok {
		t.Error("the bot rule stays")
	}

	id := e.a.Edge.Engine.Rules().Stats()[0].ID
	if code := do("PATCH", "/api/rules/"+id, `{"mode":"off"}`); code != 200 {
		t.Fatalf("rule mode: %d", code)
	}
	fileHas(t, path, "rule_modes:\n  "+id+": \"off\"\n")
	if st, _ := e.a.findRule(id); st.Mode != "off" {
		t.Errorf("the mode in effect: %s", st.Mode)
	}
	if len(e.a.Modes.All()) != 0 {
		t.Errorf("an override in the data directory too: %v", e.a.Modes.All())
	}
	if code := do("PATCH", "/api/rules/"+id, `{"mode":""}`); code != 200 {
		t.Fatalf("clear the mode: %d", code)
	}
	fileLacks(t, path, id+":")

	// Each change is in the audit log with what changed in the file.
	var page audit.Page
	e.call("GET", "/v1/audit?kind=change", "admin", nil, &page)
	found := false
	for _, en := range page.Entries {
		if d, _ := en.Fields["config_diff"].(string); strings.Contains(d, "+    ai_crawler: challenge") {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit record with the diff: %+v", page.Entries)
	}
	if old, _ := filepath.Glob(filepath.Join(e.dir, "config-history", "tempeh.yaml.2*")); len(old) < 8 {
		t.Errorf("%d versions kept", len(old))
	}
}

// What the file holds and the dashboard cannot place stays the file's.
func TestConfigFileRefuses(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, []byte("routes:\n  shop.example.com:\n    - path: /api\n      upstream: http://192.0.2.5\n    - upstream: http://192.0.2.6\n")...), 0o640)
	if _, err := e.a.Reload(); err != nil {
		t.Fatal(err)
	}
	c := dashboardActions(t, e)
	if code, body := c.do("POST", "/api/routes", `{"host":"shop.example.com","upstream":"http://192.0.2.9"}`, nil); code != http.StatusConflict ||
		!strings.Contains(body, "conditions") {
		t.Errorf("a route with conditions replaced: %d %s", code, body)
	}
	// A change tempeh would not start with never reaches the file.
	before, _ := os.ReadFile(path)
	if code, _ := c.do("PUT", "/api/bots/ai_crawler", `{"action":"challenge"}`, func(r *http.Request) {}); code != 200 {
		t.Errorf("a good change: %d", code)
	}
	os.WriteFile(path, before, 0o640)

	// Not writable (read-only, or not there for tempeh): as before, the
	// data directory, and the file's own stay fixed.
	e.a.ConfigFile.Path = filepath.Join(e.dir, "mounted-read-only", "tempeh.yaml")
	if err := e.a.ConfigFile.Writable(); err == nil {
		t.Fatal("a file that is not there is writable")
	}
	if code, _ := c.do("POST", "/api/hosts", `{"names":["new.example.com"]}`, nil); code != 200 || len(e.a.Edge.Hosts.List()) != 1 {
		t.Errorf("a host when the file is read-only: %d %v", code, e.a.Edge.Hosts.List())
	}
	if st := e.a.configFileState(); st.Writes || st.Why == "" {
		t.Errorf("state %+v", st)
	}
	e.a.Config().WriteConfig = "on"
	if code, _ := c.do("POST", "/api/hosts", `{"names":["other.example.com"]}`, nil); code != http.StatusServiceUnavailable {
		t.Errorf("write_config on and a read-only file: %d", code)
	}
}

// write_config off keeps the changes in the data directory.
func TestConfigFileOff(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	e.a.Config().WriteConfig = "off"
	e.a.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	c := dashboardActions(t, e)
	if code, _ := c.do("POST", "/api/hosts", `{"names":["shop.example.com"]}`, nil); code != 200 || len(e.a.Edge.Hosts.List()) != 1 {
		t.Errorf("%d %v", code, e.a.Edge.Hosts.List())
	}
	fileLacks(t, path, "shop.example.com")
}

// The pages editor saves into tempeh.yaml: for every host key by key, for
// one host its override; what tempeh would not load stays out.
func TestConfigFilePages(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, body := c.do("POST", "/api/pages", `{"settings":{"site_name":"Shop","light":{"accent":"#225588"}}}`, nil); code != 200 {
		t.Fatalf("for every host: %d %s", code, body)
	}
	fileHas(t, path, "pages:\n  light:\n    accent: '#225588'\n  site_name: Shop\n")
	if code, body := c.do("POST", "/api/pages", `{"host":"Blog.Example.com","settings":{"site_name":"Blog"}}`, nil); code != 200 {
		t.Fatalf("for a host: %d %s", code, body)
	}
	fileHas(t, path, "  hosts:\n    blog.example.com:\n      site_name: Blog\n")
	// The template, its contact card and footer, key by key as well.
	if code, body := c.do("POST", "/api/pages", `{"settings":{"template":"split","footer":"© {year} Shop","contact":{"phone":"+43 1 234","link":{"text":"Support","url":"https://example.com/support"}},"texts":{"contact_hours":"Mon–Fri: 9–17"}}}`, nil); code != 200 {
		t.Fatalf("template and contact: %d %s", code, body)
	}
	fileHas(t, path, "  template: split\n")
	fileHas(t, path, "  contact:\n    link:\n      text: Support\n      url: https://example.com/support\n    phone: +43 1 234\n")
	if p := e.a.Config().Pages; p.Template != "split" || p.Contact.Phone != "+43 1 234" || p.Footer != "© {year} Shop" {
		t.Errorf("not applied: %q %q %q", p.Template, p.Contact.Phone, p.Footer)
	}
	before, _ := os.ReadFile(path)
	for _, body := range []string{`{"settings":{"light":{"accent":"red"}}}`, `{"settings":{"logo":"x"}}`, `{"settings":{"texts":"x"}}`,
		`{"settings":{"template":"fancy"}}`, `{"settings":{"contact":"x"}}`, `{"settings":{"contact":{"email":"a b@example.com"}}}`} {
		if code, _ := c.do("POST", "/api/pages", body, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, code)
		}
	}
	if now, _ := os.ReadFile(path); string(now) != string(before) {
		t.Error("a refused change reached the file")
	}
	// Without a file to write there is nowhere to save.
	e.a.ConfigFile = nil
	if code, _ := c.do("POST", "/api/pages", `{"settings":{"site_name":"X"}}`, nil); code != http.StatusConflict {
		t.Errorf("without a file: %d", code)
	}
}

// A change made in tempeh.yaml goes to the other workers as ops, which
// each makes in its own file: host keys as that file writes them, and an
// op that comes twice made once.
func TestConfigFileShared(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	withAudit(t, e)
	first, _ := os.ReadFile(path)
	var sent [][]ConfigOp
	e.a.ShareConfig = func(ops []ConfigOp) { sent = append(sent, ops) }
	c := dashboardActions(t, e)
	if code, _ := c.do("POST", "/api/routes", `{"host":"API.example.com","upstream":"http://192.0.2.10:8080"}`, nil); code != 200 {
		t.Fatalf("route: %d", code)
	}
	if len(sent) != 1 || len(sent[0]) == 0 || sent[0][0].Set[1] != "api.example.com" || !sent[0][0].KeyHost {
		t.Fatalf("sent %+v", sent)
	}
	// This worker's file writes the host in capitals and quoted.
	os.WriteFile(path, append(first, []byte("\nroutes:\n  \"Shop.Example.com\":\n    upstream: http://192.0.2.1\nhosts: [Shop.Example.com]\n")...), 0o640)
	ops := []ConfigOp{
		{Set: []string{"routes", "shop.example.com"}, Value: map[string]any{"upstream": "http://192.0.2.2", "guarded": true}, KeyHost: true}, // moved: the editor guards it
		{Append: []string{"hosts"}, Item: "shop.example.com", Host: "shop.example.com"},
		{Append: []string{"hosts"}, Item: "blog.example.com", Host: "blog.example.com"},
	}
	for range 2 { // twice: made once
		if err := e.a.ApplyShared("tempeh-b", ops); err != nil {
			t.Fatal(err)
		}
	}
	fileHas(t, path, "  \"Shop.Example.com\":\n    guarded: true\n    upstream: http://192.0.2.2\n")
	fileHas(t, path, "hosts: [Shop.Example.com, blog.example.com]\n")
	if !e.a.Edge.Serves("blog.example.com") {
		t.Error("the change is not in effect")
	}
	var page audit.Page
	e.call("GET", "/v1/audit?q=tempeh-b", "admin", nil, &page)
	if page.Total != 1 || page.Entries[0].Kind != audit.KindAutomatic || page.Entries[0].Outcome != audit.OutcomeSuccess {
		t.Errorf("audit: %+v", page.Entries)
	}
	// Where this worker does not write its file, it says so.
	e.a.Config().WriteConfig = "off"
	if err := e.a.ApplyShared("tempeh-b", ops); err == nil {
		t.Error("written with write_config off")
	}
	e.call("GET", "/v1/audit?q=tempeh-b", "admin", nil, &page)
	if page.Total != 2 || page.Entries[0].Outcome != audit.OutcomeFailure {
		t.Errorf("audit of the failure: %+v", page.Entries)
	}
}

// What the dashboard kept in the data directory before tempeh wrote its
// file goes into it once, and out of the stores; a route the file's own
// stood over is dropped, as it never took a request.
func TestTakeIntoFile(t *testing.T) {
	e := setup(t)
	x, _ := state.NewExceptions("")
	e.a.Exceptions = x
	path := withConfigFile(t, e)
	withAudit(t, e)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, []byte("routes:\n  fixed.example.com:\n    upstream: http://192.0.2.1\n")...), 0o640)
	if _, err := e.a.Reload(); err != nil {
		t.Fatal(err)
	}
	// Kept as before tempeh wrote its file.
	file := e.a.ConfigFile
	e.a.ConfigFile = nil
	c := dashboardActions(t, e)
	id := e.a.Edge.Engine.Rules().Stats()[0].ID
	for _, req := range [][3]string{
		{"POST", "/api/hosts", `{"names":["shop.example.com"]}`},
		{"POST", "/api/routes", `{"host":"api.example.com","upstream":"http://192.0.2.10:8080","send_host":"upstream"}`},
		{"PUT", "/api/bots/ai_crawler", `{"action":"block"}`},
		{"PATCH", "/api/rules/" + id, `{"mode":"shadow"}`},
		{"POST", "/api/rules/" + id + "/exceptions", `{"when":"req.host_normalized == \"git.example.com\"","note":"our git server"}`},
	} {
		if code, body := c.do(req[0], req[1], req[2], nil); code != 200 {
			t.Fatalf("%v: %d %s", req, code, body)
		}
	}
	e.a.Edge.Routes.Set(stateRoute("fixed.example.com", "http://192.0.2.99"))
	if len(e.a.Edge.Hosts.List()) == 0 || len(e.a.Edge.Routes.List()) != 2 || len(e.a.Modes.All()) != 1 {
		t.Fatal("the stores were not filled")
	}
	e.a.ConfigFile = file
	var sent []ConfigOp
	e.a.ShareConfig = func(ops []ConfigOp) { sent = append(sent, ops...) }
	n, err := e.a.TakeIntoFile()
	if err != nil || n != 6 { // the host, api.example.com's added with its route, the route, the bot rule, the mode, the exception
		t.Fatalf("%d %v", n, err)
	}
	fileHas(t, path, "  - shop.example.com\n")
	fileHas(t, path, "  api.example.com:\n    guarded: true\n    host: upstream\n    upstream: http://192.0.2.10:8080\n")
	fileHas(t, path, "bots:\n  categories:\n    ai_crawler: block\n")
	fileHas(t, path, "rule_modes:\n  "+id+": shadow\n")
	fileHas(t, path, "rule_exceptions:\n  "+id+":\n    - when: req.host_normalized == \"git.example.com\"\n      note: our git server\n")
	fileLacks(t, path, "192.0.2.99")
	if len(e.a.Edge.Hosts.List())+len(e.a.Edge.Routes.List())+len(e.a.Edge.Bots.List())+len(e.a.Modes.All())+len(x.List()) != 0 {
		t.Errorf("left in the stores: %v %v %v %v", e.a.Edge.Hosts.List(), e.a.Edge.Routes.List(), e.a.Edge.Bots.List(), e.a.Modes.All())
	}
	if st, _ := e.a.findRule(id); st.Mode != "shadow" || !e.a.Edge.Serves("shop.example.com") {
		t.Errorf("not in effect from the file: %s", st.Mode)
	}
	if len(sent) != 6 {
		t.Errorf("passed on %d ops", len(sent))
	}
	var page audit.Page
	e.call("GET", "/v1/audit?q=taken+into", "admin", nil, &page)
	if page.Total != 1 || !strings.Contains(fmt.Sprint(page.Entries[0].Fields["dropped"]), "fixed.example.com") ||
		!strings.Contains(fmt.Sprint(page.Entries[0].Fields["taken"]), "(by bob)") {
		t.Errorf("audit: %+v", page.Entries)
	}
	if n, err := e.a.TakeIntoFile(); n != 0 || err != nil {
		t.Errorf("again: %d %v", n, err)
	}
}

func stateRoute(host, upstream string) state.RouteEntry {
	return state.RouteEntry{Host: host, Upstream: upstream, Added: time.Now()}
}
