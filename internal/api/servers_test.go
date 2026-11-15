package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/state"
)

// Holding an address: only one of an upstream, never the last of one
// without force, by an operator; ready lets it go.
func TestServersEndpoints(t *testing.T) {
	e := setup(t)
	main := e.a.Edge.UpstreamTargets()[0].Address
	body := func(addr, st string, extra ...string) []byte {
		return []byte(`{"address":"` + addr + `","state":"` + st + `"` + strings.Join(extra, "") + `}`)
	}
	post := func(token string, b []byte, out any) int {
		t.Helper()
		return e.call("POST", "/v1/servers", token, b, out)
	}
	for _, c := range []struct {
		b    []byte
		want int
		why  string
	}{
		{body("http://nowhere.example.com:81", "drain"), http.StatusNotFound, "an address of no upstream"},
		{body("ftp://x", "drain"), http.StatusBadRequest, "no http address"},
		{body(main, "pause"), http.StatusBadRequest, "an unknown state"},
		{body(main, "drain", `,"ttl":"10s"`), http.StatusBadRequest, "a ttl under a minute"},
		{body(main, "maintenance"), http.StatusConflict, "the only address, without force"},
		{body(main, "drain"), http.StatusConflict, "drained, without force"},
		{body(main, "ready"), http.StatusNotFound, "ready while it takes requests"},
	} {
		if code := post("admin", c.b, nil); code != c.want {
			t.Errorf("%s: %d, want %d", c.why, code, c.want)
		}
	}
	if code := post("reader", body(main, "maintenance", `,"force":true`), nil); code != http.StatusForbidden {
		t.Errorf("a viewer: %d", code)
	}
	var got state.ServerState
	if code := post("admin", body(main, "maintenance", `,"force":true,"ttl":"2h","reason":"kernel update"`), &got); code != 200 ||
		got.State != "maintenance" || got.Until.IsZero() || got.By != "admin api" || got.Reason != "kernel update" {
		t.Fatalf("with force: %d %+v", code, got)
	}
	var list []state.ServerState
	if e.call("GET", "/v1/servers", "reader", nil, &list); len(list) != 1 || list[0].Address != main {
		t.Errorf("list: %+v", list)
	}
	if st := e.a.Edge.UpstreamTargets()[0]; st.Held == nil || st.Held.State != "maintenance" {
		t.Errorf("status: %+v", st)
	}
	if code := post("admin", body(main, "ready"), nil); code != http.StatusNoContent {
		t.Errorf("ready: %d", code)
	}
	if len(e.a.Edge.Servers.List()) != 0 {
		t.Error("still held")
	}
}
