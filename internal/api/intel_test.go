package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/intel"
	"github.com/0x3e4/tempeh/internal/lookup"
	"github.com/0x3e4/tempeh/internal/report"
	"github.com/0x3e4/tempeh/internal/state"
)

// The services on the dashboard: what each offers, whether its key is set
// (never the key), a key set as a secret, and a list added from a preset,
// which tempeh.yaml gets as the preset.
func TestServicesOnTheDashboard(t *testing.T) {
	e := setup(t)
	var audit syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&audit, nil))
	e.a.Edge.Feeds = feed.New(nil, time.Hour, "", nil)
	e.a.Secrets, _ = state.NewSecrets("", nil)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	report := func() ServicesReport {
		t.Helper()
		var rep ServicesReport
		code, b := c.do("GET", "/api/services", "", nil)
		if code != 200 || json.Unmarshal([]byte(b), &rep) != nil {
			t.Fatalf("services: %d %s", code, b)
		}
		return rep
	}
	find := func(rep ServicesReport, id string) ServiceInfo {
		for _, s := range rep.Services {
			if s.ID == id {
				return s
			}
		}
		t.Fatalf("no service %s", id)
		return ServiceInfo{}
	}
	gn := find(report(), "greynoise")
	if gn.Key == nil || gn.Key.Set || gn.Key.Env != "TEMPEH_GREYNOISE_KEY" || gn.From != "built in" || len(gn.Lists) != 1 || !gn.Lists[0].Own {
		t.Fatalf("greynoise: %+v %+v", gn, gn.Key)
	}

	// A preset: tempeh.yaml names it, the definition brings the URL.
	if code, b := c.do("POST", "/api/feeds", `{"preset":"ipsum/ipsum"}`, nil); code != 200 {
		t.Fatalf("add a preset: %d %s", code, b)
	}
	fileHas(t, path, "preset: ipsum/ipsum")
	fileLacks(t, path, "raw.githubusercontent.com")
	srcs := e.a.Edge.Feeds.Sources()
	if len(srcs) != 1 || srcs[0].Name != "ipsum" || !strings.HasPrefix(srcs[0].URL, "https://raw.githubusercontent.com/") {
		t.Fatalf("taken up: %+v", srcs)
	}
	if !find(report(), "ipsum").Lists[0].Taken {
		t.Error("a list taken is not marked")
	}
	for body, want := range map[string]string{
		`{"preset":"ipsum/nope"}`:                                            "offers no such list",
		`{"preset":"nobody/x"}`:                                              "no such service",
		`{"preset":"ipsum/ipsum","key":"greynoise"}`:                         "leave key out",
		`{"preset":"crowdsec/crowdsec"}`:                                     "give its url",
		`{"preset":"crowdsec/crowdsec","url":"https://lists.example.com/x"}`: "crowdsec.net",
	} {
		if code, b := c.do("POST", "/api/feeds", body, nil); code != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}
	// A list of the account's own, its link signing itself in: a secret.
	if code, b := c.do("POST", "/api/feeds", `{"preset":"crowdsec/crowdsec","url":"https://user:pw@admin.api.crowdsec.net/v1/integrations/i1/content"}`, nil); code != 200 {
		t.Fatalf("own link: %d %s", code, b)
	}
	fileHas(t, path, "preset: crowdsec/crowdsec")
	fileLacks(t, path, "user:pw")
	if !strings.Contains(e.a.Secrets.Values()[state.SecretFeedURL+"crowdsec"], "user:pw@") {
		t.Error("the link was not kept as a secret")
	}

	// A key: set as a secret, reported as set, never shown.
	if code, b := c.do("PUT", "/api/services/abusech-none/key", `{"key":"x"}`, nil); code != 404 {
		t.Errorf("a service without a key: %d %s", code, b)
	}
	if code, b := c.do("PUT", "/api/services/greynoise/key", `{"key":"two words"}`, nil); code != 400 {
		t.Errorf("a key with a space: %d %s", code, b)
	}
	if code, b := c.do("PUT", "/api/services/greynoise/key", `{"key":"gn-secret-1"}`, nil); code != 200 || strings.Contains(b, "gn-secret-1") {
		t.Fatalf("set the key: %d %s", code, b)
	}
	if k := find(report(), "greynoise").Key; !k.Set || k.From != "dashboard" {
		t.Errorf("after setting it: %+v", k)
	}
	if v, from := ServiceKey(e.a.Config(), e.a.Secrets.Values(), "greynoise"); v != "gn-secret-1" || from != "dashboard" {
		t.Errorf("ServiceKey: %q %q", v, from)
	}
	if strings.Contains(audit.String(), "gn-secret-1") {
		t.Error("the audit log has the key")
	}
	t.Setenv("TEMPEH_GREYNOISE_KEY", "from-env")
	if code, b := c.do("PUT", "/api/services/greynoise/key", `{"key":"other"}`, nil); code != 409 || !strings.Contains(b, "TEMPEH_GREYNOISE_KEY") {
		t.Errorf("set by the environment: %d %s", code, b)
	}
}

// A list written by hand as a preset, without a name of its own, comes out
// of tempeh.yaml when it is removed on the dashboard; one the change does
// not find is not answered as removed.
func TestRemoveHandWrittenPreset(t *testing.T) {
	e := setupWith(t, "feeds:\n  every: 1h\n  lists:\n    - {preset: tor/tor}\n    - preset: ipsum/ipsum\n")
	e.a.Edge.Feeds = feed.New(e.a.Config().Feeds.Lists, time.Hour, "", nil)
	e.a.Secrets, _ = state.NewSecrets("", nil)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, b := c.do("DELETE", "/api/feeds/tor", "", nil); code != 204 {
		t.Fatalf("remove: %d %s", code, b)
	}
	fileLacks(t, path, "tor/tor")
	fileHas(t, path, "ipsum/ipsum")
	if srcs := e.a.Edge.Feeds.Sources(); len(srcs) != 1 || srcs[0].Name != "ipsum" {
		t.Fatalf("after the removal: %+v", srcs)
	}
}

// GreyNoise's key set under service keys is the one its lookups and its
// lists read: one secret, greynoise.key.
func TestGreyNoiseKeyOneSecret(t *testing.T) {
	e := setup(t)
	e.a.Edge.Feeds = feed.New(nil, time.Hour, "", nil)
	e.a.Secrets, _ = state.NewSecrets("", nil)
	withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, b := c.do("PUT", "/api/services/greynoise/key", `{"key":"gn-1"}`, nil); code != 200 {
		t.Fatalf("set: %d %s", code, b)
	}
	if got := e.a.Secrets.Values()[state.SecretGreyNoise]; got != "gn-1" {
		t.Fatalf("greynoise.key: %q", got)
	}
	if o := LookupOptions(e.a.Config(), e.a.Secrets.Values(), "greynoise"); o.Key != "gn-1" {
		t.Fatalf("the lookups' key: %q", o.Key)
	}
	// A definition's list URLs come as people may see them.
	var rep ServicesReport
	_, b := c.do("GET", "/api/services", "", nil)
	if err := json.Unmarshal([]byte(b), &rep); err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Services {
		for _, l := range s.Lists {
			if l.URL != feed.Shown(l.URL) {
				t.Errorf("%s: %s", l.Ref, l.URL)
			}
		}
	}
}

// tempeh.yaml written in flow style is not edited inside: the list stays,
// and the dashboard says so rather than answer it as removed.
func TestRemoveFromFlowStyle(t *testing.T) {
	e := setupWith(t, "feeds: {every: 1h, lists: [{preset: tor/tor}]}\n")
	e.a.Edge.Feeds = feed.New(e.a.Config().Feeds.Lists, time.Hour, "", nil)
	e.a.Secrets, _ = state.NewSecrets("", nil)
	withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, b := c.do("DELETE", "/api/feeds/tor", "", nil); code != 409 || !strings.Contains(b, "still in tempeh.yaml") {
		t.Fatalf("remove from flow style: %d %s", code, b)
	}
}

// A lookup's options: tempeh.yaml's, defaults where it leaves a limit out,
// the key from the service keys; off without a required key, and off with
// pseudonyms whatever tempeh.yaml says.
func TestLookupOptions(t *testing.T) {
	zero := 0
	e := setupWith(t, "lookups:\n  internetdb: {enabled: true}\n  abuseipdb: {enabled: true, daily_limit: 0, cache: 2h}\n")
	cfg := e.a.Config()
	sec := map[string]string{}
	o := LookupOptions(cfg, sec, "internetdb")
	if !o.Enabled || o.DailyLimit != 100 || o.MinScore != 30 || o.Cache != 168*time.Hour || o.Key != "" {
		t.Fatalf("internetdb: %+v", o)
	}
	o = LookupOptions(cfg, sec, "abuseipdb")
	if o.Enabled || LookupOffWhy(cfg, sec, "abuseipdb") == "" {
		t.Fatalf("abuseipdb without its key: %+v", o)
	}
	sec["intel.abuseipdb.key"] = "k1"
	o = LookupOptions(cfg, sec, "abuseipdb")
	if !o.Enabled || o.Key != "k1" || o.DailyLimit != zero || o.Cache != 2*time.Hour {
		t.Fatalf("abuseipdb with its key: %+v", o)
	}
	cfg.Privacy.Addresses = "pseudonymize"
	if LookupOptions(cfg, sec, "internetdb").Enabled {
		t.Fatal("on with pseudonyms")
	}
}

// The dashboard writes only what changed: a value already in effect stays
// out of tempeh.yaml, and one set back to its default comes out again.
func TestSetLookupWritesChangesOnly(t *testing.T) {
	e := setup(t)
	e.a.Edge.Lookups = lookup.NewSet(nil, nil)
	e.a.Edge.Lookups.Update(intel.MustBuiltIn(), func(string) lookup.Options { return lookup.Options{} })
	e.a.Secrets, _ = state.NewSecrets("", nil)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, b := c.do("PUT", "/api/lookups/internetdb", `{"enabled":true,"daily_limit":100,"min_score":30,"cache":"168h"}`, nil); code != 200 {
		t.Fatalf("turn on: %d %s", code, b)
	}
	fileHas(t, path, "enabled: true")
	fileLacks(t, path, "daily_limit")
	fileLacks(t, path, "min_score")
	fileLacks(t, path, "cache")
	if code, b := c.do("PUT", "/api/lookups/internetdb", `{"daily_limit":500,"cache":"24h"}`, nil); code != 200 {
		t.Fatalf("change: %d %s", code, b)
	}
	fileHas(t, path, "daily_limit: 500")
	fileHas(t, path, "cache: 24h0m0s")
	if code, b := c.do("PUT", "/api/lookups/internetdb", `{"daily_limit":100,"cache":"168h"}`, nil); code != 200 {
		t.Fatalf("back to the defaults: %d %s", code, b)
	}
	fileLacks(t, path, "daily_limit")
	fileLacks(t, path, "cache")
	if o := LookupOptions(e.a.Config(), e.a.Secrets.Values(), "internetdb"); !o.Enabled || o.DailyLimit != 100 || o.Cache != 168*time.Hour {
		t.Fatalf("in effect: %+v", o)
	}
	if code, b := c.do("POST", "/api/lookups/internetdb/check", `{"ip":"2606:4700:4700::1111%x"}`, nil); code != 400 {
		t.Errorf("a zone: %d %s", code, b)
	}
}

// The status names the lookups turned on, with the fields the search takes
// of them, for every role.
func TestStatusLookups(t *testing.T) {
	e := setupWith(t, "lookups:\n  internetdb: {enabled: true}\n")
	e.a.Secrets, _ = state.NewSecrets("", nil)
	e.a.Edge.Lookups = lookup.NewSet(nil, nil)
	e.a.Edge.Lookups.Update(intel.MustBuiltIn(), func(id string) lookup.Options {
		return LookupOptions(e.a.Config(), e.a.Secrets.Values(), id)
	})
	var st Status
	e.call("GET", "/v1/status", "reader", nil, &st)
	if len(st.Lookups) != 1 || st.Lookups[0].ID != "internetdb" || !st.Lookups[0].On || st.Lookups[0].Key != "lookup_internetdb" ||
		len(st.Lookups[0].Fields) == 0 || st.Lookups[0].Fields[0].Key != "lookup_internetdb_tags" {
		t.Fatalf("status: %+v", st.Lookups)
	}
}

// Reports stay off without AbuseIPDB's key and with pseudonyms; the
// dashboard writes only what changed, and lists the rules it reports.
func TestReportsOnTheDashboard(t *testing.T) {
	e := setupWith(t, "reports:\n  abuseipdb: {enabled: true}\n")
	e.a.Secrets, _ = state.NewSecrets("", nil)
	path := withConfigFile(t, e)
	cfg := e.a.Config()
	if o := ReportOptions(cfg, map[string]string{}); o.Enabled || !strings.Contains(ReportOffWhy(cfg, map[string]string{}), "key") {
		t.Fatalf("without a key: %+v", o)
	}
	sec := map[string]string{"intel.abuseipdb.key": "k"}
	if o := ReportOptions(cfg, sec); !o.Enabled || !o.DryRun || o.DailyLimit != 50 || o.Key != "k" {
		t.Fatalf("with the key: %+v", o)
	}
	cfg.Privacy.Addresses = "pseudonymize"
	if ReportOptions(cfg, sec).Enabled {
		t.Fatal("on with pseudonyms")
	}
	cfg.Privacy.Addresses = ""
	e.a.Edge.Reporter = report.New(ReportOptions(cfg, sec), nil, nil, nil, nil)
	c := dashboardActions(t, e)
	if code, b := c.do("PUT", "/api/reports/abuseipdb", `{"dry_run":true,"daily_limit":50}`, nil); code != 200 {
		t.Fatalf("nothing changed: %d %s", code, b)
	}
	fileLacks(t, path, "dry_run")
	fileLacks(t, path, "daily_limit")
	if code, b := c.do("PUT", "/api/reports/abuseipdb", `{"dry_run":false,"daily_limit":20}`, nil); code != 200 {
		t.Fatalf("change: %d %s", code, b)
	}
	fileHas(t, path, "dry_run: false")
	fileHas(t, path, "daily_limit: 20")
	var rep ReportsReport
	code, b := c.do("GET", "/api/reports", "", nil)
	if code != 200 || json.Unmarshal([]byte(b), &rep) != nil {
		t.Fatalf("list: %d %s", code, b)
	}
	found := false
	for _, r := range rep.Rules {
		found = found || r.ID == "sensitive-files" && r.Categories[0] == "web_app_attack"
	}
	if !found || rep.DryRun || rep.DailyLimit != 20 || !strings.Contains(rep.Comment, "tempeh") {
		t.Errorf("report: %+v", rep)
	}
}

// The check before a report: a mobile network's address, or an answer
// that cannot tell (usageType null, or in another shape), is left out.
func TestReportCheck(t *testing.T) {
	answers := map[string]string{
		"203.0.113.60": `{"data":{"abuseConfidenceScore":0,"usageType":"Fixed Line ISP","isWhitelisted":false}}`,
		"203.0.113.61": `{"data":{"abuseConfidenceScore":0,"usageType":"Mobile ISP","isWhitelisted":false}}`,
		"203.0.113.62": `{"data":{"abuseConfidenceScore":0,"usageType":null,"isWhitelisted":false}}`,
		"203.0.113.63": `{"data":{"abuseConfidenceScore":0,"usageType":["x"],"isWhitelisted":false}}`,
		"203.0.113.64": `{"data":{"abuseConfidenceScore":0,"usageType":"Fixed Line ISP","isWhitelisted":true}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, answers[r.URL.Query().Get("ipAddress")])
	}))
	defer srv.Close()
	set := lookup.NewSet(nil, nil)
	set.Update(intel.MustBuiltIn(), func(string) lookup.Options {
		return lookup.Options{DailyLimit: 10, Key: "k", Endpoint: srv.URL, Cache: time.Hour}
	})
	check := ReportCheck(set)
	for ip, want := range map[string]string{"203.0.113.60": "", "203.0.113.61": "mobile", "203.0.113.62": "cannot tell", "203.0.113.63": "cannot tell", "203.0.113.64": "benign"} {
		why, err := check(context.Background(), netip.MustParseAddr(ip))
		if err != nil || (want == "") != (why == "") || !strings.Contains(why, want) {
			t.Errorf("%s: %q %v", ip, why, err)
		}
	}
}

// The dashboard changes the report's text and what rules report as, in
// tempeh.yaml: [] leaves a rule out, null takes the entry out again.
func TestReportRulesOnTheDashboard(t *testing.T) {
	e := setupWith(t, "reports:\n  abuseipdb: {enabled: true}\n")
	e.a.Secrets, _ = state.NewSecrets("", nil)
	path := withConfigFile(t, e)
	e.a.Edge.Reporter = report.New(ReportOptions(e.a.Config(), map[string]string{}), nil, nil, nil, nil)
	c := dashboardActions(t, e)
	for _, bad := range []string{
		`{"comment":"two\nlines"}`,
		`{"comment":"` + strings.Repeat("x", 301) + `"}`,
		`{"rules":{"sensitive-files":["nope"]}}`,
		`{"rules":{"tag:":["hacking"]}}`,
		`{"rules":{"[":["hacking"]}}`,
		`{"rules":{" padded":["hacking"]}}`,
	} {
		if code, b := c.do("PUT", "/api/reports/abuseipdb", bad, nil); code != 400 {
			t.Errorf("%s: %d %s", bad, code, b)
		}
	}
	fileLacks(t, path, "comment")
	body := `{"comment":"  contact: abuse@example.com ","rules":{"sensitive-files":[],"sigma-*":["Hacking","21"],"tag:attack.t1190":["web_app_attack"],"never-there":null}}`
	if code, b := c.do("PUT", "/api/reports/abuseipdb", body, nil); code != 200 {
		t.Fatalf("change: %d %s", code, b)
	}
	fileHas(t, path, "comment: 'contact: abuse@example.com'")
	fileHas(t, path, "sensitive-files: []")
	fileHas(t, path, "- hacking")
	fileHas(t, path, "tag:attack.t1190:")
	var rep ReportsReport
	code, b := c.do("GET", "/api/reports", "", nil)
	if code != 200 || json.Unmarshal([]byte(b), &rep) != nil {
		t.Fatalf("list: %d %s", code, b)
	}
	if len(rep.Mappings) != 3 || rep.Mappings[0].Key != "sensitive-files" || len(rep.Mappings[0].Categories) != 0 || rep.Mappings[0].Fits != 1 ||
		rep.Mappings[1].Key != "sigma-*" || strings.Join(rep.Mappings[1].Categories, ",") != "hacking,web_app_attack" {
		t.Errorf("mappings: %+v", rep.Mappings)
	}
	for _, r := range rep.Rules {
		if r.ID == "sensitive-files" {
			t.Errorf("left out, still reported: %+v", r)
		}
	}
	if len(rep.Categories) != len(report.Categories) || rep.Categories[20] != "web_app_attack" || !strings.HasSuffix(rep.Comment, "contact: abuse@example.com") {
		t.Errorf("report: %+v", rep)
	}
	if code, b := c.do("PUT", "/api/reports/abuseipdb", `{"comment":"","rules":{"sensitive-files":null}}`, nil); code != 200 {
		t.Fatalf("take out: %d %s", code, b)
	}
	fileLacks(t, path, "comment")
	fileLacks(t, path, "sensitive-files")
	fileHas(t, path, "sigma-*")

	// A line in German is as long as one in English: 300 characters.
	if code, b := c.do("PUT", "/api/reports/abuseipdb", `{"comment":"`+strings.Repeat("ü", 300)+`"}`, nil); code != 200 {
		t.Errorf("300 umlauts: %d %s", code, b)
	}
	// A key the dashboard would not write, from tempeh.yaml itself: it
	// loads, and the dashboard takes it out.
	if err := os.WriteFile(path, []byte("reports:\n  abuseipdb:\n    enabled: true\n    rules:\n      ' padded': []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.Reload(); err != nil {
		t.Fatalf("an odd key no longer loads: %v", err)
	}
	if code, b := c.do("PUT", "/api/reports/abuseipdb", `{"rules":{" padded":null}}`, nil); code != 200 {
		t.Fatalf("take out an odd key: %d %s", code, b)
	}
	fileLacks(t, path, "padded")
}

// A report by hand: an address on the internet, not one tempeh trusts or
// the caller's, with a category; the check before it holds it back unless
// anyway.
func TestReportByHand(t *testing.T) {
	sent := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent++
		io.WriteString(w, `{"data":{"abuseConfidenceScore":40}}`)
	}))
	defer srv.Close()
	e := setupWith(t, "trusted_proxies: [9.9.9.0/24]\nkernel:\n  never_escalate: ['::ffff:1.1.1.0/120']\n")
	e.a.Secrets, _ = state.NewSecrets("", nil)
	c := dashboardActions(t, e)
	send := `{"ip":"8.8.8.8","categories":["web_app_attack"],"comment":"scanned /wp-admin"}`
	if code, b := c.do("POST", "/api/reports/abuseipdb/send", send, nil); code != 409 || !strings.Contains(b, "key") {
		t.Fatalf("without a key: %d %s", code, b)
	}
	if err := e.a.Secrets.Set("intel.abuseipdb.key", "k", "test"); err != nil {
		t.Fatal(err)
	}
	opt := ReportOptions(e.a.Config(), e.a.secretValues())
	opt.Endpoint = srv.URL
	check := func(_ context.Context, a netip.Addr) (string, error) {
		if a.String() == "8.8.4.4" {
			return "a content delivery network's address: many clients share it", nil
		}
		return "", nil
	}
	e.a.Edge.Reporter = report.New(opt, nil, check, nil, nil)
	for _, bad := range []string{
		`{"ip":"192.168.1.9","categories":["hacking"]}`,
		`{"ip":"203.0.113.9","categories":["hacking"]}`,
		`{"ip":"9.9.9.9","categories":["hacking"]}`,
		`{"ip":"1.1.1.1","categories":["hacking"]}`, // never_escalate, written as IPv4 in IPv6
		`{"ip":"::ffff:9.9.9.9","categories":["hacking"]}`,
		`{"ip":"127.0.0.1","categories":["hacking"]}`,
		`{"ip":"8.8.8.0/24","categories":["hacking"]}`,
		`{"ip":"8.8.8.8","categories":[]}`,
		`{"ip":"8.8.8.8","categories":["nope"]}`,
		`{"ip":"8.8.8.8","categories":["hacking"],"comment":"a\nb"}`,
		`{"ip":"8.8.8.8","categories":["hacking"],"by":"x"}`,
	} {
		if code, b := c.do("POST", "/api/reports/abuseipdb/send", bad, nil); code != 400 || sent != 0 {
			t.Errorf("%s: %d %s, sent %d", bad, code, b, sent)
		}
	}
	var out report.Outcome
	code, b := c.do("POST", "/api/reports/abuseipdb/send", send, nil)
	if code != 200 || json.Unmarshal([]byte(b), &out) != nil || out.Result != "reported" || out.Score != 40 || !out.ByHand || sent != 1 {
		t.Fatalf("sent: %d %s", code, b)
	}
	cdn := `{"ip":"8.8.4.4","categories":["hacking"]}`
	if code, b := c.do("POST", "/api/reports/abuseipdb/send", cdn, nil); code != 409 || !strings.Contains(b, `"check": "a content delivery`) || sent != 1 {
		t.Fatalf("over the check: %d %s", code, b)
	}
	if code, b := c.do("POST", "/api/reports/abuseipdb/send", strings.Replace(cdn, "}", `,"anyway":true}`, 1), nil); code != 200 || sent != 2 {
		t.Fatalf("anyway: %d %s", code, b)
	}
	e.a.Config().Privacy.Addresses = "pseudonymize"
	if code, b := c.do("POST", "/api/reports/abuseipdb/send", send, nil); code != 409 || sent != 2 {
		t.Errorf("with pseudonyms: %d %s", code, b)
	}
}

// The ranges fetched for a CDN (proxy_lists) are trusted_proxies as well:
// neither reported nor banned by hand or by an MCP client.
func TestProtectedFetchedRanges(t *testing.T) {
	dir := t.TempDir()
	secret, cache := dir+"/proof", dir+"/cdn.json"
	os.WriteFile(secret, []byte("0123456789abcdef0123456789abcdef\n"), 0o600)
	var ps []string
	for i := range 10 {
		ps = append(ps, `"11.1.`+string(rune('0'+i))+`.0/24"`)
	}
	os.WriteFile(cache, []byte(`{"cloudflare":{"prefixes":[`+strings.Join(ps, ",")+`]}}`), 0o600)
	e := setupWith(t, "trusted_proxies: [cloudflare]\nproxy_lists: {cache: "+cache+"}\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+secret+", require: true}}\n")
	in := func() bool {
		for _, p := range e.a.unbannable() {
			if p.Contains(netip.MustParseAddr("11.1.3.4")) {
				return true
			}
		}
		return false
	}
	if in() {
		t.Fatal("protected before the lists were read")
	}
	if err := e.a.Edge.CDN.Load(); err != nil {
		t.Fatal(err)
	}
	if !in() {
		t.Errorf("a fetched range is not protected: %v", e.a.unbannable())
	}
	e.a.Secrets, _ = state.NewSecrets("", nil)
	e.a.Secrets.Set("intel.abuseipdb.key", "k", "test")
	e.a.Edge.Reporter = report.New(ReportOptions(e.a.Config(), e.a.secretValues()), nil, nil, nil, nil)
	c := dashboardActions(t, e)
	if code, b := c.do("POST", "/api/reports/abuseipdb/send", `{"ip":"11.1.3.4","categories":["hacking"]}`, nil); code != 400 || !strings.Contains(b, "11.1.3.0/24") {
		t.Errorf("reported a fetched CDN address: %d %s", code, b)
	}
}
