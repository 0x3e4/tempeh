package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/0x3e4/tempeh/internal/greynoise"
	"github.com/0x3e4/tempeh/internal/state"
)

// GreyNoise on the dashboard: the key is a secret (never in tempeh.yaml, an
// answer or the audit log), the rest goes into tempeh.yaml, an address can
// be checked at once, and pseudonyms keep it off.
func TestGreyNoiseOnTheDashboard(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	gn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		keys = append(keys, r.Header.Get("key"))
		mu.Unlock()
		w.Write([]byte(`{"noise":true,"riot":false,"classification":"malicious","name":"unknown"}`))
	}))
	defer gn.Close()

	e := setup(t)
	path := withConfigFile(t, e)
	var logged syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&logged, nil))
	secrets, err := state.NewSecrets(filepath.Join(e.dir, "secrets.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.a.Secrets = secrets
	e.a.Edge.GreyNoise = greynoise.New(greynoise.Options{}, nil, nil)
	// As run.go does on a reload or a secret's change, with the fake GreyNoise.
	configure := func() {
		o := GreyNoiseOptions(e.a.Config(), secrets.Values())
		o.Endpoint = gn.URL + "/v3/community/"
		e.a.Edge.GreyNoise.Configure(o)
	}
	c := dashboardActions(t, e)
	report := func() (GreyNoiseReport, string) {
		t.Helper()
		code, b := c.do("GET", "/api/greynoise", "", nil)
		var rep GreyNoiseReport
		if code != 200 || json.Unmarshal([]byte(b), &rep) != nil {
			t.Fatalf("report: %d %s", code, b)
		}
		return rep, b
	}
	if rep, _ := report(); rep.Enabled || rep.On || rep.KeySet || rep.DailyLimit != 100 {
		t.Fatalf("before: %+v", rep)
	}

	if code, b := c.do("PUT", "/api/greynoise", `{"enabled":true,"key":"gn-sekrit","daily_limit":5,"min_score":40}`, nil); code != 200 {
		t.Fatalf("set: %d %s", code, b)
	}
	configure()
	fileHas(t, path, "greynoise:")
	fileHas(t, path, "daily_limit: 5")
	fileLacks(t, path, "gn-sekrit")
	rep, raw := report()
	if !rep.Enabled || !rep.On || !rep.KeySet || rep.KeyFrom != fromDashboard || rep.MinScore != 40 {
		t.Errorf("set: %+v", rep)
	}
	if strings.Contains(raw, "gn-sekrit") || strings.Contains(logged.String(), "gn-sekrit") {
		t.Error("the key shown in the answer or the audit log")
	}

	code, b := c.do("POST", "/api/greynoise/check", `{"ip":"203.0.113.7"}`, nil)
	var res GreyNoiseCheck
	if code != 200 || json.Unmarshal([]byte(b), &res) != nil || res.Classification != "malicious" || !res.Seen || res.IP != "203.0.113.7" {
		t.Fatalf("check: %d %s", code, b)
	}
	mu.Lock()
	if len(keys) != 1 || keys[0] != "gn-sekrit" {
		t.Errorf("keys sent: %v", keys)
	}
	mu.Unlock()
	var st Status
	if e.call("GET", "/v1/status", "reader", nil, &st); st.GreyNoise == nil || !st.GreyNoise.On || st.GreyNoise.Lookups != 1 || st.GreyNoise.DailyLimit != 5 {
		t.Errorf("status: %+v", st.GreyNoise)
	}

	for body, want := range map[string]string{
		`{"ip":"10.0.0.7"}`: "not a public address",
		`{"ip":"nonsense"}`: "an address",
	} {
		if code, b := c.do("POST", "/api/greynoise/check", body, nil); code != 400 || !strings.Contains(b, want) {
			t.Errorf("check %s: %d %s", body, code, b)
		}
	}
	for body, want := range map[string]string{
		`{"daily_limit":-1}`:  "from 0",
		`{"cache":"1s"}`:      "from 1m",
		`{"min_score":-5}`:    "from 0",
		`{"key":"two words"}`: "one word",
		`{"surprise":true}`:   "unknown field",
	} {
		if code, b := c.do("PUT", "/api/greynoise", body, nil); code != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}

	// The environment's key wins, and the dashboard leaves it alone.
	t.Setenv("TEMPEH_GREYNOISE_KEY", "from-env")
	if code, b := c.do("PUT", "/api/greynoise", `{"key":"other"}`, nil); code != 409 || !strings.Contains(b, "TEMPEH_GREYNOISE_KEY") {
		t.Errorf("over the environment: %d %s", code, b)
	}
	if rep, _ := report(); rep.KeyFrom != fromEnv {
		t.Errorf("key from: %q", rep.KeyFrom)
	}
	t.Setenv("TEMPEH_GREYNOISE_KEY", "")

	// Pseudonyms keep it off, whatever enabled says.
	cfg := *e.a.Config()
	cfg.Privacy.Addresses = "pseudonymize"
	if o := GreyNoiseOptions(&cfg, secrets.Values()); o.Enabled || o.Key != "gn-sekrit" {
		t.Errorf("with pseudonyms: %+v", o)
	}
}
