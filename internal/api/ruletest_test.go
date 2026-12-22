package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func (e *env) ruleTest(srv *httptest.Server, t RuleTest, hdr map[string]string) (int, RuleTestResult, string) {
	e.t.Helper()
	data, _ := json.Marshal(t)
	req, _ := http.NewRequest("POST", srv.URL+"/api/rules/test", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var res RuleTestResult
	json.Unmarshal(body, &res)
	return resp.StatusCode, res, string(body)
}

func TestRuleTester(t *testing.T) {
	e := setup(t)
	for _, p := range []string{"/", "/debug/vars", "/debug/pprof/", "/shop"} {
		e.browse(p)
	}
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()

	// Against the requests in memory: Sigma, and CEL with and without "rules:".
	for name, rt := range map[string]RuleTest{
		"sigma":        {Rule: customRule},
		"policy":       {Kind: "policy", Rule: "id: dbg\nwhen: req.path_normalized.startsWith('/debug/')\naction: block\n"},
		"policy rules": {Kind: "policy", Rule: "rules:\n  - id: dbg\n    when: req.path.startsWith('/debug/')\n"},
	} {
		code, res, body := e.ruleTest(srv, rt, nil)
		if code != 200 || res.TestResult == nil || res.Checked != 4 || res.Matched != 2 || len(res.Samples) != 2 ||
			res.Source != "memory" || !strings.HasPrefix(res.Samples[0].URI, "/debug/pprof") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}

	// Each match carries what the rule read of it and the request itself,
	// to open in place; a comparison that is always true is said.
	code, res, body := e.ruleTest(srv, RuleTest{Kind: "policy", Rule: "id: dbg\nwhen: req.path.startsWith('/debug/') && mcp.endpoint != ''\n"}, nil)
	if code != 200 || len(res.Samples) != 2 || res.Samples[0].Request == nil || res.Samples[0].Request.Path != res.Samples[0].URI ||
		len(res.Samples[0].Reads) != 2 || res.Samples[0].Reads[0].Name != "req.path" || res.Samples[0].Reads[0].Value != res.Samples[0].URI ||
		res.Samples[0].Reads[1].Value != "false" || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "mcp.endpoint (a bool) with the string") {
		t.Errorf("reads: %d %s", code, body)
	}

	for name, c := range map[string]struct {
		rt   RuleTest
		hdr  map[string]string
		want int
	}{
		"does not compile": {RuleTest{Rule: "title: x\nlogsource: {category: webserver}\ndetection: {condition: nope}\n"}, nil, 422},
		"typo in policy":   {RuleTest{Kind: "policy", Rule: "id: x\nwhen: 'true'\nacton: block\n"}, nil, 422},
		"two policies":     {RuleTest{Kind: "policy", Rule: "rules: [{id: a, when: 'true'}, {id: b, when: 'true'}]\n"}, nil, 422},
		"nothing":          {RuleTest{}, nil, 400},
		"bad window":       {RuleTest{Rule: customRule, Since: "30d"}, nil, 400},
		"cross-site":       {RuleTest{Rule: customRule}, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		"form post":        {RuleTest{Rule: customRule}, map[string]string{"Content-Type": "text/plain"}, 403},
	} {
		if code, _, body := e.ruleTest(srv, c.rt, c.hdr); code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, code, c.want, body)
		}
	}

	// A pasted request: LF line endings, no Content-Length, PHP2Shell's field.
	poc := "POST /upload.php HTTP/1.1\nHost: shop.example.com\nUser-Agent: python-requests/2.32\n" +
		"Content-Type: multipart/form-data; boundary=x\n\n" +
		"--x\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\n\n1\n--x\n" +
		"Content-Disposition: form-data; name=\"f\"; filename=\"a\"\n\ndata\n--x--\n"
	fieldRule := "title: progress field\nid: progress\nstatus: test\nlevel: high\nlogsource: {product: tempeh}\n" +
		"detection:\n  sel:\n    body.field: PHP_SESSION_UPLOAD_PROGRESS\n  condition: sel\n"
	code, res, body = e.ruleTest(srv, RuleTest{Rule: fieldRule, Request: poc}, nil)
	p := res.Probe
	if code != 200 || p == nil || p.Matched == nil || !*p.Matched || p.Decision.Action != "block" ||
		!strings.Contains(p.BodyLimit, "PHP_SESSION_UPLOAD_PROGRESS") || p.Request.Body.FieldCount != 1 ||
		p.Request.Host != "shop.example.com" || p.Request.Client.Category != "tool" {
		t.Fatalf("probe: %d %s", code, body)
	}

	// Absolute form, chunked body, and a rule that needs the response status.
	chunked := "POST https://api.example.com/v1/x?a=1 HTTP/1.1\r\nContent-Type: application/json\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n"
	statusRule := "title: errors\nid: errs\nstatus: test\nlevel: low\nlogsource: {category: webserver}\n" +
		"detection:\n  sel:\n    sc-status: 500\n  condition: sel\n"
	_, res, body = e.ruleTest(srv, RuleTest{Rule: statusRule, Request: chunked}, nil)
	if p := res.Probe; p == nil || !p.NeedsStatus || p.Request.Path != "/v1/x" || p.Request.Query != "a=1" ||
		p.Request.Scheme != "https" || p.Request.Body.Type != "json" || p.Request.Body.Length != -1 || !p.Request.Body.Complete {
		t.Fatalf("chunked probe: %s", body)
	}
	_, res, _ = e.ruleTest(srv, RuleTest{Rule: statusRule, Request: chunked, Status: 500}, nil)
	if p := res.Probe; p == nil || p.Matched == nil || !*p.Matched {
		t.Fatalf("with status 500: %+v", p)
	}
	// The values of a pasted body, for a draft that reads them; recorded
	// requests may lack them, and the test says so.
	draft := "id: draft\nwhen: '\"note\" in body.sqli && \"q\" in req.xss'\n"
	pasted := "POST /x?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\nHost: a.example.com\nContent-Type: application/x-www-form-urlencoded\n\nnote=1'+OR+1=1--"
	_, res, body = e.ruleTest(srv, RuleTest{Kind: "policy", Rule: draft, Request: pasted}, nil)
	if p := res.Probe; p == nil || p.Matched == nil || !*p.Matched || len(p.Reads) != 2 || p.Reads[0].Value != "[note]" {
		t.Errorf("injection probe: %s", body)
	}
	if _, _, body = e.ruleTest(srv, RuleTest{Kind: "policy", Rule: draft}, nil); !strings.Contains(body, "reads body.sqli or body.xss") {
		t.Errorf("no warning for recorded requests: %s", body)
	}
	if code, _, _ := e.ruleTest(srv, RuleTest{Request: "hello"}, nil); code != 422 {
		t.Errorf("not a request: %d", code)
	}

	// The admin API's test takes a window too.
	var tr TestResult
	if code := e.call("POST", "/v1/sigma/test?since=24h", "admin", []byte(customRule), &tr); code != 200 || tr.Source != "history 24h0m0s" {
		t.Errorf("history via the admin API: %d %+v", code, tr)
	}
}

// A loaded rule as written: a policy is its entry, comments and all, a
// Sigma rule its file.
func TestRuleSource(t *testing.T) {
	e := setup(t)
	var src RuleSource
	if code := e.call("GET", "/v1/rules/sensitive-files/source", "reader", nil, &src); code != 200 || src.Kind != "policy" ||
		src.File != "default.yaml" || !strings.HasPrefix(src.Source, "id: sensitive-files\n") || strings.Contains(src.Source, "allow-internal-health") {
		t.Fatalf("policy: %d %+v", code, src)
	}
	var sigma RuleSource
	var rules []map[string]any
	e.call("GET", "/v1/rules", "reader", nil, &rules)
	for _, r := range rules {
		if r["source"] == "sigma" {
			if code := e.call("GET", "/v1/rules/"+r["id"].(string)+"/source", "reader", nil, &sigma); code != 200 {
				t.Fatalf("sigma: %d", code)
			}
			break
		}
	}
	if sigma.Kind != "sigma" || !strings.Contains(sigma.Source, "detection:") || !strings.HasSuffix(sigma.File, ".yml") {
		t.Fatalf("sigma: %+v", sigma)
	}
	if code := e.call("GET", "/v1/rules/nope/source", "reader", nil, nil); code != 404 {
		t.Fatalf("an unknown rule: %d", code)
	}
}

// TestRuleTesterError: a pasted rule that fails on a pasted request says
// why, with CEL's whole message, to the one who pasted both; decisions keep
// the error without it.
func TestRuleTesterError(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	code, res, body := e.ruleTest(srv, RuleTest{Kind: "policy", Rule: "id: key\nwhen: ip(req.headers['x-api-key']) == ip('192.0.2.1')\naction: block\n",
		Request: "GET / HTTP/1.1\nHost: shop.example.com\nX-Api-Key: ak-Pasted1111\n\n"}, nil)
	if code != 200 || res.Probe == nil || !strings.Contains(res.Probe.Error, "ak-Pasted1111") {
		t.Fatalf("%d %s", code, body)
	}
}
