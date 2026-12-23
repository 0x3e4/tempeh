package rulesource

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

// The community's rules are other people's: they carry its name, watch
// first, and nobody can let them do more.
func TestTheCommunityIsATrustedThirdPartyAtMost(t *testing.T) {
	src := Source{Preset: Community}
	for range 2 {
		if err := src.Resolve(); err != nil || src.Name != Community || src.Trust != TrustReview || src.stands || src.URL == "" {
			t.Fatalf("%+v, %v", src, err)
		}
	}
	rel, _ := release(1, pack("a", rule("x", `req.path == "/x"`, block), rule("in", `req.path == "/y"`, "    action: allow\n"),
		rule("less", `req.path == "/y"`, "    score: -5\n"), rule("told", `req.path == "/y"`, block+"    report: [hacking]\n")))
	rel.Name = Community
	st, d := Plan(nil, src, rel, "", nil, nil)
	if len(st.Rules) != 1 || st.Rules[0].Base != engine.ModeShadow || !slices.Equal(d.New, []string{"community.x"}) || len(st.Refused) != 3 {
		t.Errorf("%+v, %+v, refused %+v", st.Rules, d, st.Refused)
	}
	// It stands in for no file of this machine.
	if st.CopyOf(src, "a.yaml", []byte(pack("a").YAML)) {
		t.Error("a community pack took the place of a file")
	}
	for name, s := range map[string]Source{
		"full":  {Preset: Community, Trust: TrustFull},
		"url":   {Preset: Community, URL: "https://rules.example.com/r.json"},
		"key":   {Preset: Community, Key: text(key(t))},
		"token": {Preset: Community, TokenFile: "/run/secrets/x"},
	} {
		if err := s.Resolve(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// One key signs both files: each preset takes its own only.
	own := Source{Preset: "tempeh"}
	if err := own.Resolve(); err != nil {
		t.Fatal(err)
	}
	if err := Accepts(nil, own, rel, ""); err == nil {
		t.Error("the community's release was taken for tempeh's own")
	}
	rel.Name = "tempeh"
	if err := Accepts(nil, src, rel, ""); err == nil {
		t.Error("tempeh's own release was taken for the community's")
	}
	// A source someone named so before there was the preset still loads.
	mine := Source{Name: Community, URL: "https://rules.example.com/r.json", Key: text(key(t)), Trust: TrustFull}
	if err := mine.Resolve(); err != nil || mine.Preset != "" {
		t.Errorf("a source of one's own named community: %v", err)
	}
}

const aboutIt = "# Requests that only an attack on Shopsoft sends.\n# Second line.\n\n# Not this.\n"

func TestAbout(t *testing.T) {
	for text, want := range map[string]string{
		aboutIt + "rules: []\n":           "Requests that only an attack on Shopsoft sends. Second line.",
		"\n#\n# After a gap.\nrules: []":  "After a gap.",
		"# One.\r\n# Two.\r\n\r\nrules:":  "One. Two.",
		"# One.\n#\n# Two.\nrules: []\n":  "One.",
		"rules:\n  # a comment of a rule": "",
		"# a\u202eb\nrules: []\n":         "a b",
		"":                                "",
	} {
		if got := (Pack{YAML: text}).About(); got != want {
			t.Errorf("%q: %q, not %q", text, got, want)
		}
	}
	if got := (Pack{YAML: "# " + strings.Repeat("long ", 200)}).About(); len(got) > 320 {
		t.Errorf("%d characters", len(got))
	}
}

func TestCheckCommunity(t *testing.T) {
	good := func(id, path string) string { return rule(id, `req.path == "`+path+`"`, block) }
	file := func(name string, rules ...string) Pack {
		return Pack{Name: name, YAML: aboutIt + "rules:\n" + strings.Join(rules, "")}
	}
	own := []Pack{pack("default", good("own-rule", "/own"))}
	if p, notes := CheckCommunity([]Pack{file("shopsoft", good("shopsoft-cart", "/1")), file("other", good("other-x", "/2"))}, own); len(p) > 0 || len(notes) > 0 {
		t.Fatalf("good packs: %q, %q", p, notes)
	}
	// From a Windows checkout it is the same.
	win := file("shopsoft", good("shopsoft-cart", "/1"))
	win.YAML = strings.ReplaceAll(win.YAML, "\n", "\r\n")
	if p, _ := CheckCommunity([]Pack{win}, own); len(p) > 0 {
		t.Errorf("CRLF: %q", p)
	}

	deep := strings.Repeat("(true || ", 60) + "true" + strings.Repeat(")", 60)
	for name, c := range map[string]struct {
		pack Pack
		want string
	}{
		"pack name":     {file("Shop_soft", good("a-rule", "/1")), "name"},
		"tempeh's pack": {file("default", good("a-rule", "/1")), "tempeh's own"},
		"added":         {file("added", good("a-rule", "/1")), "tempeh's own"},
		"no about":      {pack("shop", good("a-rule", "/1")), "first comment"},
		"no rules":      {file("shop"), "no rules"},
		"other keys":    {Pack{Name: "shop", YAML: aboutIt + "x: &t [a]\nrules:\n" + good("a-rule", "/1")}, "x"},
		"second doc":    {Pack{Name: "shop", YAML: file("shop", good("a-rule", "/1")).YAML + "---\nrules: []\n"}, "one document"},
		"broken after":  {Pack{Name: "shop", YAML: file("shop", good("a-rule", "/1")).YAML + "---\n{nope\n"}, "one document"},
		"unseen":        {Pack{Name: "shop", YAML: "# Harmless\u202e words here.\n\nrules:\n" + good("a-rule", "/1")}, "U+202E"},
		"unseen inside": {file("shop", rule("a-rule", "req.path == \"/a\u200b\"", block)), "U+200B"},
		"too long":      {Pack{Name: "shop", YAML: file("shop", good("a-rule", "/1")).YAML + strings.Repeat("# x\n", maxCommunityPack/4)}, "KB"},
		"id":            {file("shop", good("Shop.Cart", "/1")), "id"},
		"no title":      {file("shop", "  - {id: a-rule, when: 'req.path == \"/1\"', action: block}\n"), "title"},
		"allow":         {file("shop", rule("a-rule", `req.path == "/1"`, "    action: allow\n")), "lets requests through"},
		"lowers":        {file("shop", rule("a-rule", `req.path == "/1"`, "    score: -1\n")), "lowers the score"},
		"reports":       {file("shop", rule("a-rule", `req.path == "/1"`, block+"    report: [hacking]\n")), "AbuseIPDB"},
		"off":           {file("shop", rule("a-rule", `req.path == "/1"`, block+"    mode: \"off\"\n")), "off"},
		"nothing":       {file("shop", rule("a-rule", `req.path == "/1"`, "")), "does nothing"},
		"address":       {file("shop", rule("a-rule", `req.ip == "192.0.2.7"`, block)), "192.0.2.7"},
		"network":       {file("shop", rule("a-rule", `cidr("2001:db8::/32").containsIP(req.ip)`, block)), "2001:db8::/32"},
		"unknown":       {file("shop", rule("a-rule", `req.path == "/1"`, block+"    surprise: 1\n")), "a-rule"},
		"does not load": {file("shop", rule("a-rule", `req.nope(`, block)), "a-rule"},
		"anchor":        {file("shop", rule("a-rule", `&w 'req.path == "/1"'`, block), rule("b-rule", `*w`, block)), "anchor"},
		"anchor inside": {file("shop", "  - {id: a-rule, title: &w 'true', when: *w , action: block}\n"), "anchor"},
		"merge":         {file("shop", "  - id: a-rule\n    title: T\n    <<: {when: 'true'}\n    action: block\n"), "anchor"},
		"tag":           {file("shop", rule("a-rule", `!!binary dHJ1ZQ==`, block)), "!!binary"},
		"key twice":     {file("shop", rule("a-rule", `req.path == "/1"`, block+"    action: allow\n")), "already defined"},
		"folded away":   {file("shop", rule("a-rule", ">\n      req.method == \"GET\"   // only ever GET\n      && req.path == \"/x\"", block)), "// comment"},
		"plain, folded": {file("shop", rule("a-rule", "req.method == 'GET' // only GET\n      && req.path == '/x'", block)), "// comment"},
		"in by": {file("shop", rule("a-rule", `req.path == "/1"`, block+"    rate: {limit: 5, by: 'client.ip // + req.path'}\n")),
			"// comment"},
		"address, client": {file("shop", rule("a-rule", `client.ip in ["192.0.2.7"]`, block)), "192.0.2.7"},
		"costly score": {file("shop", rule("a-rule", `req.query.split("a").exists(x, req.path.split("a").exists(y, req.query.split("a").exists(z, x + y + z == "q")))`, "    score: 5\n")),
			"cost limit"},
		"deep":        {file("shop", rule("a-rule", deep, block)), "deeper"},
		"wrong type":  {file("shop", rule("a-rule", `client.asn == "396982"`, block)), "a-rule"},
		"twice":       {file("shop", good("a-rule", "/1"), good("a-rule", "/2")), "twice"},
		"same as own": {file("shop", rule("a-rule", "|\n      req.path ==\n        \"/own\"", "    score: 5\n")), "own-rule"},
		"same":        {file("shop", good("a-rule", "/1"), good("b-rule", "/1")), "a-rule"},
		"costly": {file("shop", rule("a-rule", `req.query.split("a").exists(x, req.path.split("a").exists(y, req.query.split("a").exists(z, x + y + z == "q")))`, block)),
			"cost limit"},
	} {
		p, _ := CheckCommunity([]Pack{c.pack}, own)
		if !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: %q does not say %q", name, p, c.want)
		}
	}
	if p, _ := CheckCommunity([]Pack{file("a", good("x-rule", "/1")), file("b", good("x-rule", "/2"))}, own); len(p) != 1 {
		t.Errorf("an id in two packs: %q", p)
	}
	// What a person should look at, and may be right.
	for when, want := range map[string][]string{
		`req.path.contains("evil.example.org") || req.host == "x"`:           {"evil.example.org", "req.host"},
		`req.host_normalized == "x"`:                                         {"req.host"},
		`req.query_decoded.contains("169.254.169.254")`:                      {"169.254.169.254"}, // an SSRF probe
		`req.ip == "192.0." + "2.7"`:                                         {"client's address"},
		`client . ip == "192\x2e0.2.7"`:                                      {"client's address"},
		`req.path.contains("https://x") && req.path.contains(r"\") `:         nil,
		`["Runtime::exec", "std::", 'Artisan::call'].exists(s, req.path==s)`: nil,
	} {
		p, notes := CheckCommunity([]Pack{file("shop", rule("a-rule", "|-\n      "+when, block))}, own)
		s := strings.Join(notes, "\n")
		if len(p) > 0 || len(want) == 0 && s != "" {
			t.Errorf("%s: %q, notes %q", when, p, notes)
		}
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: %q does not say %q", when, notes, w)
			}
		}
	}
	// A host in what a rate counts by.
	_, notes := CheckCommunity([]Pack{file("shop", rule("a-rule", `req.path == "/1"`, block+"    rate: {limit: 5, by: 'client.ip + \"evil.example.org\"'}\n"))}, own)
	if !strings.Contains(strings.Join(notes, "\n"), "evil.example.org") {
		t.Errorf("rate.by: %q", notes)
	}
}

func TestCommented(t *testing.T) {
	for expr, want := range map[string]bool{
		`a // b`:                           true,
		`//`:                               true,
		`a / b`:                            false,
		`x == "http://a"`:                  false,
		`x == 'a' // b`:                    true,
		`x == "\"//"`:                      false,
		`x == "\\" // "`:                   true,
		`x == r"\" // "`:                   true, // raw: \ ends nothing
		`x == bR'\' // '`:                  true,
		`x == r"//"`:                       false,
		`x == """a"//b"""`:                 false,
		`x == """a""" // b`:                true,
		`x == '''a\'''//'''`:               false,
		`x == "" // b`:                     true,
		`x == "a" && y == '//' && z == ""`: false,
		`x == "open //`:                    false, // does not compile
	} {
		if commented(expr) != want {
			t.Errorf("%s: not %v", expr, want)
		}
	}
}

// Everyone will read it: what its words name counts too.
func TestTold(t *testing.T) {
	text := "# From intern.example.org.\n\nrules:\n  - id: x   # by ops@mail.example.org\n    title: T\n    when: req.path == \"/x\"\n"
	got := Told(text, policy.Spec{Title: "Seen on shop.example.org", Description: "From 192.0.2.7", When: `req.path == "a.example.org" && req.host == "x"`,
		Rate: &policy.Rate{By: `client.ip + "b.example.org"`}})
	want := []string{"192.0.2.7", "a.example.org", "b.example.org", "intern.example.org", "mail.example.org", "shop.example.org"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestContribution(t *testing.T) {
	entry := "# Seen in the logs.\nid: shop_cart\ntitle: Cart emptied by a script\nwhen: req.path == \"/cart\"\naction: block\n"
	c, err := Contribution(entry)
	if err != nil {
		t.Fatal(err)
	}
	if c.File != "shop-cart.yaml" || !strings.HasPrefix(c.YAML, "# Cart emptied by a script\n\nrules:\n  - # Seen in the logs.\n") {
		t.Errorf("%+v", c)
	}
	if p, _ := CheckCommunity([]Pack{c.Pack()}, nil); len(p) > 0 {
		t.Errorf("it does not pass its own check: %q", p)
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host != "github.com" || u.Query().Get("filename") != c.File || u.Query().Get("value") != c.YAML || !c.Filled {
		t.Errorf("%s, %v", c.URL, err)
	}
	// The description, over several lines, goes into the comment only.
	c, err = Contribution("id: a-rule\ntitle: T\ndescription: \"First.\\nrules: []\\n\\nSecond " + strings.Repeat("word ", 30) + "\"\nwhen: 'true'\naction: block\n")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(c.YAML, "\nrules:"); n != 1 || !strings.HasPrefix(c.YAML, "# First. rules: [] Second word") {
		t.Errorf("%s", c.YAML)
	}
	// Too long for an address: GitHub opens with an empty file.
	c, err = Contribution("id: a-rule\ntitle: A long rule here\nwhen: 'req.path == \"/" + strings.Repeat("x", 9000) + "\"'\naction: block\n")
	if err != nil || c.Filled || len(c.URL) > 300 || strings.Contains(c.URL, "value") {
		t.Errorf("%v, filled %v, %d", err, c.Filled, len(c.URL))
	}
	if _, err := Contribution("- nope"); err == nil {
		t.Error("no rule, but a contribution")
	}
}

func readPacks(t *testing.T, dir string) []Pack {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	var out []Pack
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Pack{Name: strings.TrimSuffix(filepath.Base(f), ".yaml"), YAML: string(data)})
	}
	return out
}

// Every pack in the repository passes, and the signed file is one the
// preset takes whole.
func TestTheCommunitysPacks(t *testing.T) {
	packs := readPacks(t, "../../rules/community")
	if len(packs) == 0 {
		t.Fatal("no packs")
	}
	if p, _ := CheckCommunity(packs, readPacks(t, "../../policies")); len(p) > 0 {
		t.Errorf("%s", strings.Join(p, "\n"))
	}
	data, err := os.ReadFile("../../rules/community.json")
	if err != nil {
		t.Fatal(err)
	}
	src := Source{Preset: Community}
	if err := src.Resolve(); err != nil {
		t.Fatal(err)
	}
	rel, txt, err := Open(data, src.keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := Accepts(nil, src, rel, txt); err != nil {
		t.Fatal(err)
	}
	if st, _ := Plan(nil, src, rel, txt, nil, nil); len(st.Rules) == 0 || len(st.Refused) > 0 {
		t.Errorf("%d rules, refused %+v", len(st.Rules), st.Refused)
	}
}

func TestTheWordPressPack(t *testing.T) {
	data, err := os.ReadFile("../../rules/community/wordpress.yaml")
	if err != nil {
		t.Fatal(err)
	}
	list, err := entries(Pack{Name: "wordpress", YAML: string(data)})
	if err != nil {
		t.Fatal(err)
	}
	hits := func(method, target string, headers map[string]string) []string {
		t.Helper()
		path, query, _ := strings.Cut(target, "?")
		req := &engine.Request{Method: method, Path: path, Query: query, Headers: headers}
		out := []string{}
		for _, e := range list {
			r, err := policy.Compile(e.spec, "")
			if err != nil {
				t.Fatal(err)
			}
			if got, err := r.Eval(req, engine.PhaseRequest); err != nil {
				t.Fatalf("%s: %v", e.ID, err)
			} else if got == engine.True {
				out = append(out, e.ID)
			}
		}
		return out
	}
	in := map[string]string{"cookie": "wordpress_logged_in_0123=admin%7C1"}
	for _, c := range []struct {
		target  string
		headers map[string]string
		want    []string
	}{
		{"/?author=1", nil, []string{"wordpress-author-scan"}},
		{"/index.php?x=1&author=12", nil, []string{"wordpress-author-scan"}},
		{"/?author_name=jo", nil, nil},
		{"/?coauthor=1", nil, nil},
		{"/?author=jo", nil, nil},
		{"/wp-admin/edit.php?author=1", nil, nil},
		{"/?author=1", in, nil},
		{"/wp-json/wp/v2/users", nil, []string{"wordpress-users-listed"}},
		{"/wp-json/wp/v2/users/3?context=embed", nil, []string{"wordpress-users-listed"}},
		{"/?rest_route=/wp/v2/users", nil, []string{"wordpress-users-listed"}},
		{"/index.php?rest_route=%2Fwp%2Fv2%2Fusers%2F1", nil, []string{"wordpress-users-listed"}},
		{"/wp-json/wp/v2/users?who=authors", in, nil},
		{"/wp-json/wp/v2/users/me", map[string]string{"authorization": "Basic eA=="}, nil},
		{"/wp-json/WP/v2/Users", nil, []string{"wordpress-users-listed"}},
		{"/?rest_route=/wp/v2/USERS", nil, []string{"wordpress-users-listed"}},
		{"/?rest.route=/wp/v2/users", nil, []string{"wordpress-users-listed"}},
		{"/?interest_route=/wp/v2/users", nil, nil},
		{"/index.php/?author=1", nil, []string{"wordpress-author-scan"}},
		{"/wp-content/uploads/x.pht", nil, []string{"wordpress-upload-run"}},
		{"/wp-content/uploads/x.php56", nil, []string{"wordpress-upload-run"}},
		{"/wp-content/uploads/x.phtography.jpg", nil, nil},
		{"/wp-json/wp/v2/posts", nil, nil},
		{"/wp-json/wp/v2/users-of-a-plugin", nil, nil},
		{"/wp-content/uploads/2026/12/x.php", nil, []string{"wordpress-upload-run"}},
		{"/blog/wp-content/uploads/x.PHTML?cmd=id", nil, []string{"wordpress-upload-run"}},
		{"/wp-content/uploads/x.php/y.jpg", nil, []string{"wordpress-upload-run"}},
		{"/wp-content/uploads/2026/12/photo.jpg", nil, nil},
		{"/wp-content/uploads/how-to-php.pdf", nil, nil},
		{"/wp-content/plugins/x/ajax.php", nil, nil},
	} {
		if got := hits("GET", c.target, c.headers); !slices.Equal(got, append([]string{}, c.want...)) {
			t.Errorf("%s: %v, not %v", c.target, got, c.want)
		}
	}
}
