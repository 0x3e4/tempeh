package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/confedit"

	"gopkg.in/yaml.v3"
)

// A host's routes read from tempeh.yaml are written back as people write
// them: one route as a mapping, one plain address as that address, the
// fields in reading order, nothing that is not set; the JSON the other
// workers get comes back to the same YAML.
func TestRouteDocForms(t *testing.T) {
	src := `- name: api
  path: /api
  methods: [GET, POST]
  backend: api
  timeout: {response: 10m}
- when: |-
    "x-beta" in req.headers
    && cidr("10.0.0.0/8").containsIP(req.ip)
  upstream:
    - http://beta-a:3000
    - {url: "http://beta-b:3000", weight: 3}
    - {url: "http://beta-c:3000", backup: true}
  health: {path: /healthz, interval: 5s}
  guarded: true
- upstream: http://web:3000
`
	var l RouteListDoc
	if err := yaml.Unmarshal([]byte(src), &l); err != nil {
		t.Fatal(err)
	}
	if len(l) != 3 || l[1].Upstream[1].Weight != 3 || !l[1].Upstream[2].Backup || l[0].Timeout.Response != "10m" || !l[1].Guarded {
		t.Fatalf("read: %+v", l)
	}
	out, err := yaml.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"- name: api\n  path: /api\n  methods:\n", "  backend: api\n  timeout:\n    response: 10m\n",
		"  upstream:\n    - http://beta-a:3000\n    - url: http://beta-b:3000\n      weight: 3\n", "- upstream: http://web:3000\n"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "strip_prefix") || strings.Contains(string(out), "guarded: false") {
		t.Errorf("unset fields written:\n%s", out)
	}

	// Through JSON, as another worker gets it: the same YAML.
	b, _ := json.Marshal(l)
	var v any
	_ = json.Unmarshal(b, &v)
	back, err := reshape(ShapeRoutes, v)
	if err != nil {
		t.Fatal(err)
	}
	out2, _ := yaml.Marshal(back)
	if string(out2) != string(out) {
		t.Errorf("after JSON:\n%s\nbefore:\n%s", out2, out)
	}

	// One route is a mapping.
	one, _ := yaml.Marshal(RouteListDoc{{Upstream: UpstreamDoc{{URL: "http://a:1"}}, Guarded: true}})
	if string(one) != "upstream: http://a:1\nguarded: true\n" {
		t.Errorf("one route:\n%s", one)
	}
	var single RouteListDoc
	if err := yaml.Unmarshal([]byte("upstream: http://a:1\nhost: upstream\n"), &single); err != nil || len(single) != 1 || single[0].Host != "upstream" {
		t.Errorf("one route read: %+v %v", single, err)
	}
	if _, err := reshape("nope", 1); err == nil {
		t.Error("an unknown shape")
	}
}

// What a URL in a config diff carries that is nobody else's comes out.
func TestRedactSecrets(t *testing.T) {
	in := "+    upstream: https://user:pw@origin.example.net:8443/app?token=abc\n-  - apprise://x?key=1 # note\n+ url: http://plain.example/\n"
	out := redactSecrets(in)
	for _, gone := range []string{"user:pw", "token=abc", "key=1"} {
		if strings.Contains(out, gone) {
			t.Errorf("%q left in:\n%s", gone, out)
		}
	}
	for _, kept := range []string{"https://…@origin.example.net:8443/app?…", "http://plain.example/", "# note"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q lost:\n%s", kept, out)
		}
	}
}

// A config diff keeps a secret written inline next to the change out of
// what is kept and shipped: context lines show their keys only, a changed
// line its value unless its key names a secret.
func TestRedactDiff(t *testing.T) {
	before := "logging:\n  outputs:\n    - url: https://logs.example.net/in\n      headers:\n        Authorization: Bearer LOGTOKEN1\ndashboard:\n  oidc:\n    client_id: tempeh\n    client_secret: OIDCSECRET1\n"
	after := before + "bots:\n  categories:\n    ai_crawler: challenge\n    api_key: NEWKEY1\n"
	d := redactDiff(confedit.Diff([]byte(before), []byte(after)))
	for _, gone := range []string{"OIDCSECRET1", "NEWKEY1", "tempeh"} {
		if strings.Contains(d, gone) {
			t.Errorf("%q left in:\n%s", gone, d)
		}
	}
	for _, kept := range []string{"+    ai_crawler: challenge", " client_secret: …", "+    api_key: …", "+bots:"} {
		if !strings.Contains(d, kept) {
			t.Errorf("%q lost:\n%s", kept, d)
		}
	}
	// A changed header line in the middle, with context around it.
	after = strings.Replace(before, "LOGTOKEN1", "LOGTOKEN2", 1)
	d = redactDiff(confedit.Diff([]byte(before), []byte(after)))
	for _, gone := range []string{"LOGTOKEN1", "LOGTOKEN2", "OIDCSECRET1"} {
		if strings.Contains(d, gone) {
			t.Errorf("%q left in:\n%s", gone, d)
		}
	}
	if !strings.Contains(d, "-        Authorization: …") || !strings.Contains(d, "+        Authorization: …") {
		t.Errorf("the change itself is gone:\n%s", d)
	}
}

// Regression: a changed line kept every value whose own key named no
// secret: a block's lines, a {flow} value, a list item, a comment, a
// header written with capitals, a key the list of secret words missed,
// a URL with its secret in the path. The dashboard writes some of these
// itself: it rewrites a notify: {...} it changes as a block.
func TestRedactDiffShapes(t *testing.T) {
	before := "notify: {apprise_url: http://apprise:8000, key: APPRISEKEY1, urls: [\"https://hooks.slack.com/services/T0/B0/SLACKSECRET1\"]}\n" +
		"# client_secret: COMMENTSECRET1\nstate:\n  max_clients: 1000\n"
	after := "notify:\n  apprise_url: http://apprise:8000\n  key: APPRISEKEY1\n  urls:\n    - https://hooks.slack.com/services/T0/B0/SLACKSECRET1\n" +
		"state:\n  max_clients: 5000\n" +
		"dashboard:\n  oidc:\n    client_secret: |\n      BLOCKSECRET1\n    note: >-\n      FOLDSECRET1\n" +
		"logging:\n  outputs:\n    - url: https://discord.example.com/api/webhooks/1/PATHSECRET1\n      headers: {Authorization: Bearer FLOWHDR1}\n" +
		"    - headers:\n        X-Honeycomb-Team: HONEY1\n        X Auth Token: SPACESECRET1\n        pass: PASS1\n" +
		"hosts:\n  - shop.example.com\n  - LISTSECRET1\n  - 203.0.113.0/24\n  - eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.c2ln\n"
	d := redactDiff(confedit.Diff([]byte(before), []byte(after)))
	for _, gone := range []string{"APPRISEKEY1", "SLACKSECRET1", "COMMENTSECRET1", "BLOCKSECRET1", "FOLDSECRET1",
		"PATHSECRET1", "FLOWHDR1", "HONEY1", "SPACESECRET1", "PASS1", "LISTSECRET1", "eyJ"} {
		if strings.Contains(d, gone) {
			t.Errorf("%q left in:\n%s", gone, d)
		}
	}
	for _, kept := range []string{"+  max_clients: 5000", "-  max_clients: 1000", "+  apprise_url: http://apprise:8000",
		"+    - https://hooks.slack.com/…", "+    client_secret: …", "+  - shop.example.com", "+  - 203.0.113.0/24",
		"+    - url: https://discord.example.com/…", "+        X-Honeycomb-Team: …", "+      headers: …", "+    note: >-", "-# …"} {
		if !strings.Contains(d, kept) {
			t.Errorf("%q lost:\n%s", kept, d)
		}
	}
}
