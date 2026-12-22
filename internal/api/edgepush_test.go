package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/state"
)

// cloudflareTo sends what goes to Cloudflare's API to the test's server.
type cloudflareTo struct{ to http.Handler }

func (c cloudflareTo) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasPrefix(r.URL.String(), edgepush.CloudflareAPI+"/accounts/") {
		return nil, errors.New("not to Cloudflare: " + r.URL.String())
	}
	w := httptest.NewRecorder()
	c.to.ServeHTTP(w, r)
	return w.Result(), nil
}

// withEdgePush gives e an edge_push over a list with one entry, whose
// comment is what comment says.
func (e *env) withEdgePush(comment *string) {
	id := strings.Repeat("0a", 16)
	cfg := e.a.Config()
	cfg.EdgePush.Mode = edgepush.ModeDryRun
	cfg.EdgePush.Cloudflare.AccountID, cfg.EdgePush.Cloudflare.ListID, cfg.EdgePush.Cloudflare.Token = id, id, strings.Repeat("t", 40)
	list := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/items") {
			io.WriteString(w, `{"success":true,"result":[{"id":"1","ip":"9.9.9.9","comment":"`+*comment+`"}]}`)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"tempeh_blocks","kind":"ip","num_items":1}}`)
	})
	e.a.SignedIn, _ = state.NewSignedIn("")
	e.a.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	e.a.EdgePush = &edgepush.Pusher{Options: func() *edgepush.Options { return e.a.Config().EdgePushOptions() },
		Protected: e.a.Edge.CDN.Prefixes, SignedIn: e.a.SignedIn.From, Bans: e.a.Edge.Bans,
		Client: edgepush.NewClient(cloudflareTo{list}), Log: e.a.Log}
}

func TestEdgePushAPI(t *testing.T) {
	e := setup(t)
	// Off: said so, and not in the status or the metrics.
	var rep edgepush.Report
	var st Status
	if code := e.call("GET", "/v1/edge-push", "reader", nil, &rep); code != 200 || rep.Mode != "off" {
		t.Fatalf("off: %d %+v", code, rep)
	}
	if code := e.call("POST", "/v1/edge-push/sync", "admin", nil, nil); code != 409 {
		t.Fatalf("a look while off: %d", code)
	}
	if e.call("GET", "/v1/status", "reader", nil, &st); st.EdgePush != nil {
		t.Fatalf("%+v", st.EdgePush)
	}

	comment := edgepush.Mark{Ban: "0123456789ab"}.String()
	e.withEdgePush(&comment)
	e.a.Edge.Bans.Add("ip", "8.8.8.8", "scans", time.Hour)
	e.a.Edge.Bans.Add("cidr", "104.16.0.0/16", "a CDN's", time.Hour)
	if code := e.call("POST", "/v1/edge-push/sync", "reader", nil, nil); code != 403 {
		t.Fatalf("a look with the read token: %d", code)
	}
	if code := e.call("POST", "/v1/edge-push/sync", "admin", nil, &rep); code != 200 || rep.Look == nil || rep.Look.Error != "" || rep.Look.Entries != 1 ||
		len(rep.Entries) != 1 || rep.Entries[0].Prefix.String() != "8.8.8.8/32" || rep.Held["protected"] != 1 {
		t.Fatalf("%d %+v", code, rep)
	}
	comment = "our office"
	if code := e.call("POST", "/v1/edge-push/sync", "admin", nil, &rep); code != 200 || !strings.Contains(rep.Look.Error, "tempeh did not make") {
		t.Fatalf("%d %+v", code, rep.Look)
	}
	e.call("GET", "/v1/status", "reader", nil, &st)
	if s := st.EdgePush; s == nil || s.Total != 1 || s.Entries != nil || s.HeldBans != nil || s.Look == nil {
		t.Fatalf("%+v", st.EdgePush)
	}
	req, _ := http.NewRequest("GET", e.admin.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer reader")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), "\ntempeh_edge_push_entries 1\n") || !strings.Contains(string(b), "\ntempeh_edge_push_list_ok 0\n") {
		t.Fatal("not in the metrics")
	}
}

// busyShared is what workers share while another one looks.
type busyShared struct{}

func (busyShared) Load(context.Context) ([]byte, error) { return nil, nil }
func (busyShared) Save(context.Context, []byte) error   { return nil }
func (busyShared) Lock(time.Duration) (func(), error)   { return nil, edgepush.ErrBusy }

// While another worker looks, a look asked for is put off.
func TestEdgePushSyncBusy(t *testing.T) {
	e := setup(t)
	comment := "x"
	e.withEdgePush(&comment)
	e.a.EdgePush.Shared = busyShared{}
	req, _ := http.NewRequest("POST", e.admin.URL+"/v1/edge-push/sync", nil)
	req.Header.Set("Authorization", "Bearer admin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "60" || !strings.Contains(string(b), "another worker") {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, b)
	}
}

// Where the dashboard is used from is kept while edge_push is on, and a
// ban of it is not handed on: only for who has a role there.
func TestEdgePushSignedIn(t *testing.T) {
	e := setupWith(t, "trusted_proxies: [127.0.0.1, '::1']\ndashboard: {roles: {viewer: [ann]}, user_header: X-User}\n")
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	get := func(user, addr string) int {
		req, _ := http.NewRequest("GET", srv.URL+"/api/status", nil)
		req.Header.Set("X-User", user)
		req.Header.Set("X-Forwarded-For", addr)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	comment := "x"
	e.withEdgePush(&comment)
	wait := func(want ...string) {
		t.Helper()
		var got []string
		for range 1000 {
			got = nil
			for _, p := range e.a.SignedIn.From() {
				got = append(got, p.String())
			}
			if slices.Equal(got, want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%v, want %v", got, want)
	}
	on := e.a.Config
	e.a.Config = func() *config.Config { c := *on(); c.EdgePush.Mode = "off"; return &c }
	get("ann", "8.8.4.4")
	e.a.Config = on
	if code := get("bob", "8.8.4.4"); code != 403 {
		t.Fatalf("no role: %d", code)
	}
	if code := get("ann", "8.8.8.8"); code != 200 {
		t.Fatalf("a viewer: %d", code)
	}
	wait("8.8.8.8/32")
	e.a.Edge.Bans.Add("ip", "8.8.8.8", "", 0)
	e.a.Edge.Bans.Add("ip", "8.8.4.4", "", 0)
	if rep := e.a.EdgePush.Report(true); rep.Total != 1 || rep.Entries[0].Prefix.Addr() != netip.MustParseAddr("8.8.4.4") || rep.Held["signed_in"] != 1 {
		t.Fatalf("%+v", rep)
	}
}

// Nobody passes a ban off as tempeh's own for following the canary.
func TestBanReasonCanary(t *testing.T) {
	e := setup(t)
	if code := e.call("POST", "/v1/bans", "admin", []byte(`{"kind":"ip","value":"8.8.8.8","reason":"agent canary: x"}`), nil); code != 400 {
		t.Fatalf("%d", code)
	}
}

func TestRestoreLeavesEdgePush(t *testing.T) {
	now := map[string]any{"edge_push": map[string]any{"mode": "off"}}
	then := map[string]any{"edge_push": map[string]any{"mode": "dry_run"}}
	if why := restoreRefused("edge_push", now, then, "the snapshot"); !strings.Contains(why, "only in tempeh.yaml") {
		t.Fatalf("%q", why)
	}
}
