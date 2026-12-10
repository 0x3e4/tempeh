package api

import (
	"net/http"
	"testing"
)

// PUT /v1/network writes what network says into tempeh.yaml: for every
// host or one of its own (network.hosts), a key left out staying as it
// is; DELETE takes a host's out. GET shows it, with what tempeh does
// without a setting of network's.
func TestNetworkSettings(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	if code := e.call("PUT", "/v1/network", "reader", []byte(`{"grpc":"on"}`), nil); code != 403 {
		t.Errorf("a reader changed it: %d", code)
	}
	for _, bad := range []string{`{}`, `{"grpc":"yes"}`, `{"grpc":"inherit"}`, `{"pseudo_ipv4":"on"}`,
		`{"pseudo_ipv4":"inherit"}`, `{"country_header":"X Country"}`, `{"country_header":"X-Real-IP"}`,
		`{"country_header":"inherit"}`, `{"true_client_ip":"inherit"}`, `{"host":"a b","grpc":"on"}`,
		`{"host":"shop.example.com","grpc":"inherit"}`, `{"host":"shop.example.com","true_client_ip":"maybe"}`,
		`{"grpc":"on","nope":1}`} {
		if code := e.call("PUT", "/v1/network", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	var rep NetworkReport
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"grpc":"on","country_header":"cf-ipcountry","pseudo_ipv4":"add"}`), &rep); code != 200 {
		t.Fatalf("every host's: %d", code)
	}
	fileHas(t, path, "network:\n")
	fileHas(t, path, "  grpc: true\n")
	fileHas(t, path, "  country_header: Cf-Ipcountry\n")
	fileHas(t, path, "  pseudo_ipv4: add\n")
	if !rep.GRPC || rep.CountryHeader != "Cf-Ipcountry" || rep.PseudoIPv4 != "add" || rep.TrueClientIP {
		t.Errorf("report %+v", rep)
	}
	if n := e.a.Config().NetworkFor("any.example.com"); !n.GRPC || n.CountryHeader != "Cf-Ipcountry" {
		t.Errorf("config %+v", n)
	}
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"host":"API.example.com","grpc":"off","country_header":"","true_client_ip":"on"}`), &rep); code != 200 {
		t.Fatalf("a host's: %d", code)
	}
	fileHas(t, path, "    api.example.com:\n      grpc: false\n      country_header: \"\"\n      true_client_ip: true\n")
	if len(rep.Hosts) != 1 || rep.Hosts[0].Host != "api.example.com" || rep.Hosts[0].GRPC == nil || *rep.Hosts[0].GRPC {
		t.Errorf("hosts %+v", rep.Hosts)
	}
	if n := e.a.Config().NetworkFor("api.example.com"); n.GRPC || n.CountryHeader != "" || !n.TrueClientIP || n.PseudoIPv4 != "add" {
		t.Errorf("api: %+v", n)
	}
	// A key left out stays; inherit takes every host's again.
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"host":"api.example.com","grpc":"inherit","pseudo_ipv4":"overwrite"}`), &rep); code != 200 {
		t.Fatalf("inherit: %d", code)
	}
	if n := e.a.Config().NetworkFor("api.example.com"); !n.GRPC || n.CountryHeader != "" || !n.TrueClientIP || n.PseudoIPv4 != "overwrite" {
		t.Errorf("after inherit: %+v", n)
	}
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"host":"api.example.com","country_header":"inherit","true_client_ip":"inherit","pseudo_ipv4":"inherit"}`), nil); code != 400 {
		t.Errorf("an entry of nothing: %d", code)
	}
	if code := e.call("DELETE", "/v1/network/hosts/blog.example.com", "admin", nil, nil); code != 404 {
		t.Errorf("a host without an entry: %d", code)
	}
	if code := e.call("DELETE", "/v1/network/hosts/api.example.com", "admin", nil, &rep); code != 200 || len(rep.Hosts) != 0 {
		t.Fatalf("delete: %d %+v", code, rep.Hosts)
	}
	fileLacks(t, path, "\n  hosts:") // the last entry out: no empty hosts left behind
	if n := e.a.Config().NetworkFor("api.example.com"); n.CountryHeader != "Cf-Ipcountry" || n.TrueClientIP {
		t.Errorf("after delete: %+v", n)
	}
	if code := e.call("GET", "/v1/network", "reader", nil, &rep); code != 200 || rep.Listen == nil || rep.Hosts == nil {
		t.Errorf("get: %d %+v", code, rep)
	}
}

// The dashboard: an admin changes it, from the page only.
func TestNetworkSettingsDashboard(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, _ := c.do("PUT", "/api/network", `{"grpc":"on"}`, func(r *http.Request) { r.Header.Del(actionHeader) }); code != 403 {
		t.Errorf("without the page's header: %d", code)
	}
	if code, b := c.do("PUT", "/api/network", `{"host":"*.example.net","pseudo_ipv4":"add"}`, nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "    '*.example.net':\n      pseudo_ipv4: add\n")
}

// method_override: drop or keep, for every host or one; a host's entry
// keeps it when another key of the entry changes.
func TestNetworkMethodOverride(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	for _, bad := range []string{`{"method_override":"allow"}`, `{"method_override":"inherit"}`, `{"host":"api.example.com","method_override":"on"}`} {
		if code := e.call("PUT", "/v1/network", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	var rep NetworkReport
	if code := e.call("GET", "/v1/network", "reader", nil, &rep); code != 200 || rep.MethodOverride != "drop" {
		t.Errorf("default: %d %q", code, rep.MethodOverride)
	}
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"host":"api.example.com","method_override":"keep"}`), &rep); code != 200 {
		t.Fatalf("a host's: %d", code)
	}
	fileHas(t, path, "    api.example.com:\n      method_override: keep\n")
	if len(rep.Hosts) != 1 || rep.Hosts[0].MethodOverride == nil || *rep.Hosts[0].MethodOverride != "keep" || rep.MethodOverride != "drop" {
		t.Errorf("report %+v", rep)
	}
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"host":"api.example.com","grpc":"on"}`), nil); code != 200 {
		t.Fatalf("another key: %d", code)
	}
	if n := e.a.Config().NetworkFor("api.example.com"); n.MethodOverride != "keep" || !n.GRPC {
		t.Errorf("api: %+v", n)
	}
	if n := e.a.Config().NetworkFor("www.example.com"); n.MethodOverride != "drop" {
		t.Errorf("www: %+v", n)
	}
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"method_override":"keep"}`), &rep); code != 200 || rep.MethodOverride != "keep" {
		t.Fatalf("every host's: %d %+v", code, rep)
	}
	fileHas(t, path, "  method_override: keep\n")
	if code := e.call("PUT", "/v1/network", "admin", []byte(`{"host":"api.example.com","method_override":"inherit","grpc":"inherit"}`), nil); code != 400 {
		t.Errorf("an entry of nothing: %d", code)
	}
}
