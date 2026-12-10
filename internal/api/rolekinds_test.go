package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// An entry with a kind names only a name of that kind; one without names
// any, as before kinds. Case is ignored for ASCII letters only, and a
// subject is compared exactly.
func TestRoleKinds(t *testing.T) {
	roles := config.Roles{
		Admin:    []string{"group:tempeh-admins", "Email:boss@example.com", "sub:AbC-1"},
		Operator: []string{"user:carol", "soc"},
		Viewer:   []string{"group:staff"},
	}
	for _, c := range []struct {
		names []string
		want  Role
	}{
		{[]string{named("group", "Tempeh-Admins")}, RoleAdmin},
		{[]string{named("user", "tempeh-admins")}, RoleNone},      // a user who picked the group's name
		{[]string{named("user", "boss@example.com")}, RoleNone},   // or an admin's address as their name
		{[]string{named("email", "BOSS@example.com")}, RoleAdmin}, // a verified address
		{[]string{named("group", "boss@example.com")}, RoleNone},  // a group named like the address
		{[]string{named("sub", "AbC-1")}, RoleAdmin},              //
		{[]string{named("sub", "abc-1")}, RoleNone},               // a subject exactly
		{[]string{named("user", "AbC-1")}, RoleNone},              //
		{[]string{named("user", "Carol")}, RoleOperator},          //
		{[]string{named("group", "carol")}, RoleNone},             //
		{[]string{named("group", "SOC")}, RoleOperator},           // no kind: any, as before
		{[]string{named("user", "soc")}, RoleOperator},            //
		{[]string{named("user", "ſoc")}, RoleNone},                // U+017F is no s
		{[]string{named("group", "tempeh-adminſ")}, RoleNone},     //
		{[]string{named("group", "staff"), named("user", "x")}, RoleViewer},
		{[]string{"any:tempeh-admins", "any:soc"}, RoleOperator}, // held from before kinds: only entries without one
		{[]string{"tempeh-admins"}, RoleNone},                    // never written bare; read as from before
	} {
		if got := roleFor(roles, "oidc", c.names); got != c.want {
			t.Errorf("%q: %s, want %s", c.names, got, c.want)
		}
	}

	// Sessions and grants from before kinds hold bare names.
	if got := asHeld([]string{"carol", "u-1", "soc"}, false); got[0] != "any:carol" || got[2] != "any:soc" {
		t.Errorf("held from before kinds: %q", got)
	}
	if got := grantNames(state.MCPGrant{Names: []string{"user:carol"}, Typed: true}); len(got) != 1 || got[0] != "user:carol" {
		t.Errorf("a grant's names: %q", got)
	}
	if got := grantNames(state.MCPGrant{Names: []string{"user:carol"}}); got[0] != "any:user:carol" {
		t.Errorf("a grant from before kinds whose name looks typed: %q", got)
	}
	if roleFor(roles, "oidc", grantNames(state.MCPGrant{Names: []string{"group:tempeh-admins"}})) != RoleNone {
		t.Error("a bare name held from before kinds took a kind it spelled itself")
	}

	// Whose grants are whose stays as it was.
	for _, p := range []who{{auth: "oidc", names: []string{named("user", "carol"), named("sub", "u-1")}},
		{auth: "oidc", names: asHeld([]string{"carol", "u-1"}, false)}} {
		if o := p.owner(); o != "sub:u-1" {
			t.Errorf("owner of %q: %s", p.names, o)
		}
	}
	// No subject where it stands: the user, never another kind's name.
	if o := (who{user: "Carol", auth: "oidc", names: []string{named("user", "carol"), named("group", "u-1")}}).owner(); o != "user:carol" {
		t.Errorf("owner without a subject: %s", o)
	}
}

// Signed in with OIDC: the user claim is a user name whatever it holds,
// only a verified address is an email, and only the groups claim names
// groups.
func TestOIDCRoleKinds(t *testing.T) {
	e := setup(t)
	f := newTestIdP(t)
	d := &e.a.Config().Dashboard
	d.Hosts, d.Auth = []string{dashHost}, "oidc"
	d.Roles = config.Roles{Admin: []string{"group:tempeh-admins", "email:boss@example.com"}, Operator: []string{"user:carol"}, Viewer: []string{"group:staff"}}
	d.OIDC = config.OIDC{Issuer: f.srv.URL, ClientID: "tempeh", RedirectURL: "https://" + dashHost + "/auth/callback", Session: time.Hour}
	e.a.Auth = NewDashboardAuth(d.OIDC, f.srv.Client())
	e.a.Auth.SetKey([]byte("k"))
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(path string, c ...*http.Cookie) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Host = dashHost
		for _, c := range c {
			req.AddCookie(c)
		}
		r, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	roleOf := func(claims map[string]any) string {
		t.Helper()
		f.claims = func(nonce string) map[string]any {
			out := map[string]any{"iss": f.srv.URL, "aud": "tempeh", "sub": "u-9", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix()}
			for k, v := range claims {
				out[k] = v
			}
			return out
		}
		r := do("/auth/login")
		r.Body.Close()
		to, _ := url.Parse(r.Header.Get("Location"))
		f.nonce = to.Query().Get("nonce")
		r = do("/auth/callback?code=c&state="+url.QueryEscape(to.Query().Get("state")), r.Cookies()[0])
		r.Body.Close()
		for _, c := range r.Cookies() {
			if c.Name == sessionCookie && c.Value != "" {
				a := do("/api/actions", c)
				b, _ := io.ReadAll(a.Body)
				a.Body.Close()
				var got struct{ Role string }
				json.Unmarshal(b, &got)
				return got.Role
			}
		}
		return "none"
	}
	for _, c := range []struct {
		claims map[string]any
		want   string
	}{
		{map[string]any{"preferred_username": "Tempeh-Admins"}, "none"},
		{map[string]any{"preferred_username": "boss@example.com"}, "none"},
		{map[string]any{"preferred_username": "x", "email": "boss@example.com", "email_verified": false}, "none"},
		{map[string]any{"preferred_username": "x", "email": "Boss@example.com", "email_verified": true}, "admin"},
		{map[string]any{"preferred_username": "x", "groups": []string{"TEMPEH-ADMINS"}}, "admin"},
		{map[string]any{"preferred_username": "carol"}, "operator"},
		{map[string]any{"preferred_username": "x", "groups": []string{"carol", "staff"}}, "viewer"},
		{map[string]any{"preferred_username": "group:tempeh-admins"}, "none"}, // a kind spelled in the name stays the name's
		{map[string]any{"preferred_username": "x", "groups": []string{"user:carol", "email:boss@example.com"}}, "none"},
	} {
		if got := roleOf(c.claims); got != c.want {
			t.Errorf("%v: %s, want %s", c.claims, got, c.want)
		}
	}

	// A session from before kinds: its bare names, one spelled like a kind,
	// are named only by entries without one.
	old := &http.Cookie{Name: sessionCookie, Value: e.a.Auth.seal("session",
		session{User: "old", Names: []string{"group:tempeh-admins", "u-8", "soc"}, Exp: time.Now().Add(time.Hour).Unix()})}
	roleWith := func() string {
		a := do("/api/actions", old)
		b, _ := io.ReadAll(a.Body)
		a.Body.Close()
		var got struct{ Role string }
		json.Unmarshal(b, &got)
		return got.Role
	}
	if r := roleWith(); r == "admin" || r == "operator" || r == "viewer" {
		t.Errorf("a session from before kinds under kinds: %s", r)
	}
	d.Roles = config.Roles{Admin: []string{"group:tempeh-admins"}, Operator: []string{"soc"}}
	if r := roleWith(); r != "operator" {
		t.Errorf("a session from before kinds, named by an entry without one: %s", r)
	}
}

// Behind a login proxy, the user header names a user and the groups
// header groups.
func TestProxyRoleKinds(t *testing.T) {
	e := setup(t)
	c := dashboardActions(t, e)
	d := &e.a.Config().Dashboard
	d.GroupsHeader = "X-authentik-groups"
	d.Roles = config.Roles{Admin: []string{"group:tempeh-admins", "user:root"}, Viewer: []string{"group:staff"}}
	for _, s := range []struct {
		user, groups, want string
	}{
		{"tempeh-admins", "staff", "viewer"},
		{"bob", "tempeh-admins", "admin"},
		{"bob", "root", "none"},
		{"ROOT", "", "admin"},
		{"group:tempeh-admins", "", "none"}, // a kind spelled in the name stays the name's
		{"bob", "user:root|group:tempeh-admins", "none"},
	} {
		_, body := c.do("GET", "/api/actions", "", func(r *http.Request) {
			r.Header.Set("X-authentik-username", s.user)
			r.Header.Set("X-authentik-groups", s.groups)
		})
		var got struct{ Role string }
		json.Unmarshal([]byte(body), &got)
		if got.Role == "" {
			got.Role = "none"
		}
		if got.Role != s.want {
			t.Errorf("user %q groups %q: %s, want %s (%s)", s.user, s.groups, got.Role, s.want, body)
		}
	}
}

// An MCP grant from before kinds holds bare names: one spelled like a kind
// takes none, and the grant's role is read from entries without one.
func TestGrantRoleKinds(t *testing.T) {
	e := setup(t)
	e.a.Config().Dashboard.Roles = config.Roles{Admin: []string{"group:tempeh-admins"}, Operator: []string{"soc"}, Viewer: []string{"group:staff"}}
	old := state.MCPGrant{Names: []string{"group:tempeh-admins"}, Auth: "oidc"}
	if r := e.a.grantRole(old); r != RoleNone {
		t.Errorf("a grant from before kinds whose name spells one: %s", r)
	}
	if r := e.a.grantRole(state.MCPGrant{Names: []string{"group:tempeh-admins"}, Typed: true, Auth: "oidc"}); r != RoleViewer {
		t.Errorf("a grant with kinds, read up to its scope: %s", r)
	}
	if r := e.a.grantRole(state.MCPGrant{Names: []string{"soc"}, Auth: "oidc"}); r != RoleViewer {
		t.Errorf("a grant from before kinds, named by an entry without one: %s", r)
	}
}
