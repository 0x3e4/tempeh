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

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// Notifications set on the dashboard: the server, destinations and key are
// kept as secrets (never in tempeh.yaml, never in an answer or the audit
// log), the rest goes into tempeh.yaml, an environment variable wins, and a
// test message goes out at once.
func TestNotifyOnTheDashboard(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	apprise := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}))
	defer apprise.Close()

	e := setup(t)
	path := withConfigFile(t, e)
	var logged syncBuffer
	e.a.Log = slog.New(slog.NewJSONHandler(&logged, nil))
	e.a.Edge.Notifier = notify.New(e.a.Config().Notify, nil)
	secrets, err := state.NewSecrets(filepath.Join(e.dir, "secrets.json"), func(v map[string]string) {
		e.a.Edge.Notifier.Configure(NotifyOptions(e.a.Config(), v))
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a.Secrets = secrets
	c := dashboardActions(t, e)
	report := func() (NotifyReport, string) {
		t.Helper()
		code, b := c.do("GET", "/api/notify", "", nil)
		var rep NotifyReport
		if code != 200 || json.Unmarshal([]byte(b), &rep) != nil {
			t.Fatalf("report: %d %s", code, b)
		}
		return rep, b
	}
	if rep, _ := report(); rep.On || !rep.Writes || len(rep.Kinds) == 0 {
		t.Fatalf("before: %+v", rep)
	}

	server := strings.Replace(apprise.URL, "http://", "http://ops:hunter2@", 1)
	body := `{"server":"` + server + `","destinations":["ntfy://ntfy.example.com/alerts","discord://1234/sekrit-token"]}`
	if code, b := c.do("PUT", "/api/notify", body, nil); code != 200 {
		t.Fatalf("set: %d %s", code, b)
	}
	rep, raw := report()
	if !rep.On || rep.ServerFrom != fromDashboard || rep.Destinations != 2 || rep.DestinationsFrom != fromDashboard || rep.Server != apprise.URL {
		t.Errorf("set: %+v", rep)
	}
	for _, secret := range []string{"hunter2", "sekrit-token", "ntfy.example.com"} {
		if strings.Contains(raw, secret) || strings.Contains(logged.String(), secret) {
			t.Errorf("%s shown in the answer or the audit log", secret)
		}
		fileLacks(t, path, secret)
	}

	if code, b := c.do("PUT", "/api/notify", `{"events":["ban","attack"],"batch":"10s","attack_blocks_per_min":50,"tag":"ops"}`, nil); code != 200 {
		t.Fatalf("the rest: %d %s", code, b)
	}
	fileHas(t, path, "batch: 10s")
	fileHas(t, path, "attack_blocks_per_min: 50")
	if rep, _ := report(); rep.Batch != "10s" || rep.AttackBlocks != 50 || len(rep.Events) != 2 || rep.Tag != "ops" {
		t.Errorf("the rest, taken up: %+v", rep)
	}

	if code, b := c.do("POST", "/api/notify/test", "", nil); code != 200 {
		t.Fatalf("test: %d %s", code, b)
	}
	mu.Lock()
	if len(got) != 1 || got[0]["urls"] != "ntfy://ntfy.example.com/alerts discord://1234/sekrit-token" || !strings.Contains(got[0]["title"].(string), "test") {
		t.Errorf("test message: %v", got)
	}
	mu.Unlock()
	if rep, _ := report(); rep.Sent != 1 || rep.LastSent.IsZero() {
		t.Errorf("after the test: %+v", rep)
	}

	for body, want := range map[string]string{
		`{"server":"ftp://apprise.example.com"}`: "http://",
		`{"server":"http://169.254.169.254/"}`:   "metadata",
		`{"destinations":["not a url"]}`:         "Apprise URL",
		`{"events":["everything"]}`:              "not a kind",
		`{"batch":"1ms"}`:                        "1s to 10m",
		`{"key":"../admin"}`:                     "letters",
		`{"attack_blocks_per_min":-1}`:           "0 (off)",
		`{"surprise":true}`:                      "unknown field",
	} {
		if code, b := c.do("PUT", "/api/notify", body, nil); code != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}

	// An environment variable wins, and the dashboard cannot change it.
	t.Setenv("TEMPEH_APPRISE_URL", "http://apprise.example.com:8000")
	if code, b := c.do("PUT", "/api/notify", `{"server":"http://other.example.com"}`, nil); code != 409 || !strings.Contains(b, "TEMPEH_APPRISE_URL") {
		t.Errorf("over the environment: %d %s", code, b)
	}
	if rep, _ := report(); rep.ServerFrom != fromEnv {
		t.Errorf("server from: %q", rep.ServerFrom)
	}
	t.Setenv("TEMPEH_APPRISE_URL", "")

	// Taking the server out turns alerts off: tempeh.yaml names none.
	if code, b := c.do("PUT", "/api/notify", `{"server":""}`, nil); code != 200 {
		t.Fatalf("take out: %d %s", code, b)
	}
	if rep, _ := report(); rep.On || rep.ServerFrom != "" || e.a.Edge.Notifier.Enabled(notify.Ban) {
		t.Errorf("after taking the server out: %+v", rep)
	}
}
