package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

// PUT /v1/robots writes a host's own robots.txt lines into tempeh.yaml
// (robots.hosts), DELETE takes them out; GET shows the entries, and a
// host's file as the upstream has it beside what tempeh answers.
func TestRobotsSettings(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	if code := e.call("PUT", "/v1/robots", "reader", []byte(`{"host":"shop.example.com","mode":"add","text":"User-agent: x\nDisallow: /\n"}`), nil); code != 403 {
		t.Errorf("a reader changed it: %d", code)
	}
	for _, bad := range []string{`{}`, `{"host":"shop.example.com"}`, `{"host":"shop.example.com","mode":"off","text":"User-agent: x"}`,
		`{"host":"shop.example.com","mode":"add","text":"Disallow: /"}`, `{"host":"shop.example.com","mode":"add","text":""}`,
		`{"host":"a b","mode":"add","text":"User-agent: x"}`, `{"host":"*","mode":"add","text":"User-agent: x"}`,
		`{"host":"shop.example.com","mode":"replace","text":"<html>"}`, `{"host":"shop.example.com","mode":"replace","text":"Disallow: /\u2028"}`,
		`{"host":"shop.example.com","mode":"add","text":"User-agent: x","nope":1}`} {
		if code := e.call("PUT", "/v1/robots", "admin", []byte(bad), nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code := e.call("PUT", "/v1/robots", "admin", []byte(`{"host":"shop.example.com","mode":"replace","text":"`+strings.Repeat("# 64 KiB and more\n", 4000)+`"}`), nil); code != 400 && code != 413 {
		t.Errorf("too long: %d", code)
	}
	var rep RobotsReport
	if code := e.call("PUT", "/v1/robots", "admin", []byte(`{"host":"Shop.example.com","mode":"add","text":"User-agent: GPTBot\r\nDisallow: /\r\n"}`), &rep); code != 200 {
		t.Fatalf("save: %d", code)
	}
	fileHas(t, path, "robots:\n  hosts:\n    shop.example.com:\n      mode: add\n      text: |\n        User-agent: GPTBot\n        Disallow: /\n")
	if len(rep.Hosts) != 1 || rep.Hosts[0].Host != "shop.example.com" || rep.Hosts[0].Text != "User-agent: GPTBot\nDisallow: /\n" || !rep.Enabled {
		t.Errorf("report %+v", rep)
	}
	if en, ok := e.a.Config().RobotsFor("shop.example.com"); !ok || en.Mode != "add" {
		t.Errorf("config: %+v %v", en, ok)
	}
	if code := e.call("PUT", "/v1/robots", "admin", []byte(`{"host":"*.example.net","mode":"replace","text":""}`), &rep); code != 200 || len(rep.Hosts) != 2 {
		t.Fatalf("an empty file in place: %d %+v", code, rep.Hosts)
	}
	fileHas(t, path, "    '*.example.net':\n      mode: replace\n      text: \"\"\n")
	// Lines as people paste them: a tab in front, empty lines around, a
	// lone \r at the end; saved tidied, the way they go out.
	if code := e.call("PUT", "/v1/robots", "admin", []byte(`{"host":"tidy.example.com","mode":"add","text":"\n\n\tUser-agent: x \n\nDisallow: /\r\r"}`), &rep); code != 200 {
		t.Fatalf("tidied: %d", code)
	}
	fileHas(t, path, "    tidy.example.com:\n      mode: add\n      text: |\n        User-agent: x\n")
	if en, _ := e.a.Config().RobotsFor("tidy.example.com"); en.Text != "User-agent: x\n\nDisallow: /\n" {
		t.Errorf("tidied: %q", en.Text)
	}
	if code := e.call("DELETE", "/v1/robots/hosts/tidy.example.com", "admin", nil, &rep); code != 200 || len(rep.Hosts) != 2 {
		t.Fatalf("remove tidied: %d %+v", code, rep.Hosts)
	}

	// The view: the upstream's file, and what goes out in its place.
	var v RobotsViewDoc
	if code := e.call("GET", "/v1/robots/shop.example.com", "reader", nil, &v); code != 200 {
		t.Fatalf("view: %d", code)
	}
	if v.Upstream.Status != 200 || v.Upstream.Body != "ok" || v.Entry == nil || v.Served == nil || v.Served.Body != "ok\n\nUser-agent: GPTBot\nDisallow: /\n" {
		t.Errorf("view %+v", v)
	}
	if code := e.call("GET", "/v1/robots/blog.example.org", "reader", nil, &v); code != 200 || v.Entry != nil || v.Served != nil || v.Upstream.Body != "ok" {
		t.Errorf("view without an entry: %d %+v", code, v)
	}
	for _, bad := range []string{"*.example.net", "a%20b"} {
		if code := e.call("GET", "/v1/robots/"+bad, "reader", nil, nil); code != 400 {
			t.Errorf("view of %s: %d", bad, code)
		}
	}
	// A preview: a reader may see it too; nothing is written.
	before, _ := os.ReadFile(path)
	if code := e.call("POST", "/v1/robots/preview", "reader", []byte(`{"host":"blog.example.org","mode":"replace","text":"User-agent: *\nDisallow: /\n"}`), &v); code != 200 ||
		v.Served == nil || v.Served.Body != "User-agent: *\nDisallow: /\n" {
		t.Errorf("preview: %d %+v", code, v)
	}
	if code := e.call("POST", "/v1/robots/preview", "reader", []byte(`{"host":"shop.example.com","mode":"off"}`), &v); code != 200 || v.Entry != nil || v.Served != nil {
		t.Errorf("preview off: the upstream's file as it is: %d %+v", code, v)
	}
	if code := e.call("POST", "/v1/robots/preview", "reader", []byte(`{"host":"shop.example.com","mode":"add","text":"Disallow: /"}`), nil); code != 400 {
		t.Errorf("preview of lines that would not load: %d", code)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a preview wrote tempeh.yaml")
	}

	if code := e.call("DELETE", "/v1/robots/hosts/blog.example.org", "admin", nil, nil); code != 404 {
		t.Errorf("a host without an entry: %d", code)
	}
	if code := e.call("DELETE", "/v1/robots/hosts/shop.example.com", "reader", nil, nil); code != 403 {
		t.Errorf("a reader took it out: %d", code)
	}
	if code := e.call("DELETE", "/v1/robots/hosts/shop.example.com", "admin", nil, &rep); code != 200 || len(rep.Hosts) != 1 {
		t.Fatalf("delete: %d %+v", code, rep.Hosts)
	}
	if code := e.call("DELETE", "/v1/robots/hosts/*.example.net", "admin", nil, &rep); code != 200 || len(rep.Hosts) != 0 {
		t.Fatalf("delete the last: %d %+v", code, rep.Hosts)
	}
	fileLacks(t, path, "\n  hosts:") // the last entry out: no empty hosts left behind
	if _, ok := e.a.Config().RobotsFor("shop.example.com"); ok {
		t.Error("still in effect after delete")
	}
}

// The dashboard: an admin changes it from the page only; the preview is
// the page's too.
func TestRobotsSettingsDashboard(t *testing.T) {
	e := setup(t)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if code, _ := c.do("PUT", "/api/robots", `{"host":"shop.example.com","mode":"add","text":"User-agent: x\nDisallow: /\n"}`, func(r *http.Request) { r.Header.Del(actionHeader) }); code != 403 {
		t.Errorf("without the page's header: %d", code)
	}
	if code, b := c.do("PUT", "/api/robots", `{"host":"shop.example.com","mode":"add","text":"User-agent: x\nDisallow: /\n"}`, nil); code != 200 {
		t.Fatalf("save: %d %s", code, b)
	}
	fileHas(t, path, "    shop.example.com:\n      mode: add\n")
	var v RobotsViewDoc
	if code, b := c.do("POST", "/api/robots/preview", `{"host":"shop.example.com","mode":"replace","text":"User-agent: *\nAllow: /\n"}`, nil); code != 200 || json.Unmarshal([]byte(b), &v) != nil || v.Served == nil || v.Served.Body != "User-agent: *\nAllow: /\n" {
		t.Errorf("preview: %d %s", code, b)
	}
	v = RobotsViewDoc{}
	if code, b := c.do("GET", "/api/robots/shop.example.com", "", nil); code != 200 || json.Unmarshal([]byte(b), &v) != nil || v.Served == nil || v.Served.Body != "ok\n\nUser-agent: x\nDisallow: /\n" {
		t.Errorf("view: %d %s", code, b)
	}
	if code, _ := c.do("DELETE", "/api/robots/hosts/shop.example.com", "", nil); code != 200 {
		t.Errorf("delete: %d", code)
	}
}

// Another worker takes an entry passed on only in the shape it loads.
func TestRobotsShape(t *testing.T) {
	v, err := reshape(ShapeRobotsHost, map[string]any{"mode": "add", "text": "User-agent: x\nDisallow: /\n"})
	if err != nil || v == nil {
		t.Fatalf("%v %v", v, err)
	}
	for _, bad := range []map[string]any{{"mode": "add", "text": "Disallow: /"}, {"mode": "merge", "text": "User-agent: x"},
		{"mode": "add", "text": "User-agent: x", "when": "true"}} {
		if _, err := reshape(ShapeRobotsHost, bad); err == nil {
			t.Errorf("%v: taken", bad)
		}
	}
}
