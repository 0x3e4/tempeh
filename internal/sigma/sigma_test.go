package sigma

import (
	"os"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

func req(method, uri, ua string) *engine.Request {
	r := &engine.Request{Method: method, Proto: "HTTP/1.1", Host: "example.com",
		Headers: map[string]string{"user-agent": ua}}
	r.Path, r.Query = uri, ""
	for i := 0; i < len(uri); i++ {
		if uri[i] == '?' {
			r.Path, r.Query = uri[:i], uri[i+1:]
			break
		}
	}
	return r
}

func mustCompile(t *testing.T, src string) engine.Rule {
	t.Helper()
	opt := DefaultOptions()
	opt.Categories = append(opt.Categories, "proxy")
	r, err := Compile([]byte(src), opt)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The SQL injection rule from SigmaHQ excludes 404 responses. Inline, the
// response is unknown, so the negated filter must not prevent a match.
const sqliRule = `
title: SQL Injection Strings In URI
id: 5513deaf-f49a-46c2-a6c8-3f111b5cb453
status: test
logsource: {category: webserver}
detection:
  selection:
    cs-method: 'GET'
  keywords:
    - '=select '
    - 'UNION SELECT'
    - "'1'='1"
  filter_main_status:
    sc-status: 404
  condition: selection and keywords and not 1 of filter_main_*
level: high
`

func TestNegatedResponseFilterMatchesInline(t *testing.T) {
	r := mustCompile(t, sqliRule)
	if m := r.Meta(); m.Score != 60 || m.Mode != engine.ModeEnforce {
		t.Fatalf("meta = %+v", m)
	}
	cases := map[string]engine.Tri{
		"/items?id=1+UNION+SELECT+password+FROM+users": engine.True, // '+' decoded to space
		"/items?id=1%20UNION%20SELECT%20x":             engine.True,
		"/items?id=1%2527%253D%25271":                  engine.False, // no keyword
		"/items?q=%271%27%3D%271":                      engine.True,  // '1'='1 encoded
		"/items?id=42":                                 engine.False,
	}
	for uri, want := range cases {
		got, _ := r.Eval(req("GET", uri, "x"), engine.PhaseRequest)
		if got != want {
			t.Errorf("%s: got %v, want %v", uri, got, want)
		}
	}
}

func TestPositiveResponseFieldDefers(t *testing.T) {
	r := mustCompile(t, `
title: webshell hit
logsource: {category: webserver}
detection:
  sel:
    cs-uri-stem|endswith: '/shell.php'
    sc-status: 200
  condition: sel
level: critical
`)
	q := req("POST", "/uploads/shell.php", "x")
	if got, _ := r.Eval(q, engine.PhaseRequest); got != engine.Unknown {
		t.Fatalf("request phase: got %v, want Unknown", got)
	}
	q.Status = 200
	if got, _ := r.Eval(q, engine.PhaseResponse); got != engine.True {
		t.Fatalf("response phase: got %v, want True", got)
	}
	q.Status = 404
	if got, _ := r.Eval(q, engine.PhaseResponse); got != engine.False {
		t.Fatalf("404: got %v, want False", got)
	}
}

func TestModifiers(t *testing.T) {
	r := mustCompile(t, `
title: modifiers
logsource: {category: webserver}
detection:
  sel_ua:
    c-useragent|startswith: 'sqlmap/'
  sel_traversal:
    cs-uri-query|contains|all: ['..', 'etc', 'passwd']
  sel_wildcard:
    cs-uri-stem: '/wp-*/xmlrpc.php'
  sel_regex:
    cs-uri-stem|re: '^/\.(git|env|svn)'
  sel_b64:
    cs-uri-query|base64offset|contains: 'cmd.exe'
  internal:
    c-ip|cidr: '10.0.0.0/8'
  condition: 1 of sel_* and not internal
`)
	cases := []struct {
		uri, ua, ip string
		want        engine.Tri
	}{
		{"/", "sqlmap/1.8#stable", "1.2.3.4", engine.True},
		{"/", "SQLMAP/1.8", "1.2.3.4", engine.True}, // case-insensitive
		{"/download?f=..%2F..%2Fetc%2Fpasswd", "x", "1.2.3.4", engine.True},
		{"/download?f=..%252F..%252Fetc%252Fpasswd", "x", "1.2.3.4", engine.True}, // double-encoded
		{"/wp-content/xmlrpc.php", "x", "1.2.3.4", engine.True},
		{"/.env", "x", "1.2.3.4", engine.True},
		{"/.ENV", "x", "1.2.3.4", engine.False}, // |re is case-sensitive
		{"/run?x=Y21kLmV4ZQ", "x", "1.2.3.4", engine.True},
		{"/.git/config", "x", "10.1.2.3", engine.False}, // excluded
		{"/index.html", "Mozilla/5.0", "1.2.3.4", engine.False},
	}
	for _, c := range cases {
		q := req("GET", c.uri, c.ua)
		q.ClientIP = c.ip
		if got, _ := r.Eval(q, engine.PhaseRequest); got != c.want {
			t.Errorf("%s ua=%s ip=%s: got %v, want %v", c.uri, c.ua, c.ip, got, c.want)
		}
	}
}

func TestUnsupported(t *testing.T) {
	opt := DefaultOptions()
	for name, src := range map[string]string{
		"lookahead": "logsource: {category: webserver}\ndetection:\n  s:\n    cs-uri-stem|re: '(?=x)'\n  condition: s",
		"field":     "logsource: {category: webserver}\ndetection:\n  s:\n    Image: x\n  condition: s",
		"agg":       "logsource: {category: webserver}\ndetection:\n  s:\n    cs-method: GET\n  condition: s | count() > 5",
		"modifier":  "logsource: {category: webserver}\ndetection:\n  s:\n    cs-uri|windash: x\n  condition: s",
		"logsource": "logsource: {product: windows}\ndetection:\n  s:\n    cs-method: GET\n  condition: s",
	} {
		if _, err := Compile([]byte(src), opt); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// TestSigmaHQCorpus compiles a checkout of the SigmaHQ repository when
// TEMPEH_SIGMA_CORPUS points at it, and reports coverage.
func TestSigmaHQCorpus(t *testing.T) {
	dir := os.Getenv("TEMPEH_SIGMA_CORPUS")
	if dir == "" {
		t.Skip("TEMPEH_SIGMA_CORPUS not set")
	}
	files, _ := policy.Expand([]string{dir})
	opt := DefaultOptions()
	opt.Categories = []string{"webserver", "proxy"}
	rep := Load(files, opt)
	t.Logf("loaded %d, skipped %d, failed %d", len(rep.Loaded), len(rep.Skipped), len(rep.Failed))
	for _, f := range rep.Failed {
		t.Logf("FAILED %s: %s", f.File, f.Reason)
	}
	// Exercise every loaded rule once to catch panics.
	for _, r := range rep.Loaded {
		r.Eval(req("GET", "/index.php?id=1%27%20OR%201=1--", "Mozilla/5.0"), engine.PhaseRequest)
	}
}

// Regression: cs-uri-query rules written for a path still match when a
// query string is appended, and null checks look at the query alone.
func TestURIQuerySemantics(t *testing.T) {
	r := mustCompile(t, `
title: f5 bash
logsource: {category: webserver}
detection:
  sel:
    cs-uri-query|endswith: '/mgmt/tm/util/bash'
  eq:
    cs-uri-query: '/upload.ova'
  noquery:
    cs-uri-query: null
  condition: sel or (eq and noquery)
`)
	cases := map[string]engine.Tri{
		"/mgmt/tm/util/bash":       engine.True,
		"/mgmt/tm/util/bash?x=1":   engine.True,
		"//mgmt/tm/./util/bash":    engine.True, // normalized path
		"/upload.ova":              engine.True,
		"/upload.ova?a=b":          engine.False, // has a query: null filter fails
		"/mgmt/tm/util/bash/other": engine.False,
	}
	for uri, want := range cases {
		if got, _ := r.Eval(req("POST", uri, "x"), engine.PhaseRequest); got != want {
			t.Errorf("%s: got %v, want %v", uri, got, want)
		}
	}
}

func TestOverrideValidation(t *testing.T) {
	opt := DefaultOptions()
	opt.Overrides = map[string]Override{"x": {Mode: "enforced"}}
	_, err := Compile([]byte("id: x\nlogsource: {category: webserver}\ndetection:\n  s:\n    cs-method: GET\n  condition: s"), opt)
	if err == nil {
		t.Fatal("typo in override mode accepted")
	}
}

func TestBodyFields(t *testing.T) {
	r := mustCompile(t, `
title: Upload progress field
id: body-test
status: test
logsource: {product: tempeh}
detection:
  selection:
    body.type: multipart
    body.field: PHP_SESSION_UPLOAD_PROGRESS
  deep:
    body.depth|gte: 8
  condition: selection or deep
level: high
`)
	q := req("POST", "/upload.php", "curl/8")
	q.Body = engine.BodyInfo{Type: "multipart", Fields: []string{"title", "php_session_upload_progress"}}
	if got, _ := r.Eval(q, engine.PhaseRequest); got != engine.True {
		t.Fatal("field name")
	}
	q = req("POST", "/", "curl/8")
	q.Body = engine.BodyInfo{Type: "form", Depth: 9}
	if got, _ := r.Eval(q, engine.PhaseRequest); got != engine.True {
		t.Fatal("depth")
	}
	if got, _ := r.Eval(req("GET", "/", "curl/8"), engine.PhaseRequest); got != engine.False {
		t.Fatal("no body")
	}
}
