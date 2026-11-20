package api

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/feed"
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
// lists read, as its own form sets it: one secret, greynoise.key.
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
	if o := GreyNoiseOptions(e.a.Config(), e.a.Secrets.Values()); o.Key != "gn-1" {
		t.Fatalf("the lookups' key: %q", o.Key)
	}
	// And the other way round: set on GreyNoise's own form, read as the service's key.
	if code, b := c.do("PUT", "/api/greynoise", `{"key":"gn-2"}`, nil); code != 200 {
		t.Fatalf("set on its form: %d %s", code, b)
	}
	if v, from := ServiceKey(e.a.Config(), e.a.Secrets.Values(), "greynoise"); v != "gn-2" || from != "dashboard" {
		t.Fatalf("service key: %q %q", v, from)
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
