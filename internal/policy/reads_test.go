package policy

import (
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// A rule says what its condition reads, with the request's values: the
// longest paths once each, a header by its key, not a comprehension's own
// variable, none where the request has nothing.
func TestReads(t *testing.T) {
	r, err := Compile(Spec{ID: "claude-mcp", When: `client.asn == 396982 && mcp.endpoint && mcp.name == "docs" && ` +
		`req.headers["user-agent"].contains("Claude") && mcp.tools.exists(t, t.startsWith("get_")) && client.asn > 0`, Action: "allow"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Method: "POST", Path: "/mcp", Headers: map[string]string{"user-agent": "Claude-User/1.0"}}
	req.Client.ASN = 396982
	req.MCP.Endpoint, req.MCP.Tools = "docs", []string{"get_page", "search"}
	got := engine.ReadsOf(r, req)
	var lines []string
	for _, x := range got {
		lines = append(lines, x.Name+"="+x.Value)
	}
	want := []string{"client.asn=396982", "mcp.endpoint=true", "mcp.name=docs", `req.headers["user-agent"]=Claude-User/1.0`, "mcp.tools=[get_page, search]"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("reads\n%v\nwant\n%v", lines, want)
	}
	// A header the request lacks reads as none.
	bare := &engine.Request{Method: "GET", Path: "/"}
	if got := engine.ReadsOf(r, bare); got[3].Value != "none" {
		t.Errorf("a missing header: %+v", got[3])
	}
}

// A long value is cut, so fifty matches stay readable.
func TestReadsCut(t *testing.T) {
	r, err := Compile(Spec{ID: "long", When: `req.path.startsWith("/x")`}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Method: "GET", Path: "/x" + strings.Repeat("a", 500)}
	if v := engine.ReadsOf(r, req)[0].Value; len([]rune(v)) != 160 || !strings.HasSuffix(v, "…") {
		t.Errorf("%d runes: %q", len([]rune(v)), v)
	}
}

// A comparison of a value with a constant of another kind is said at load:
// mcp.endpoint is a bool, so != "" holds for every request. A header,
// there on some requests only, is not judged; the shipped rules have none.
func TestTypeWarnings(t *testing.T) {
	r, err := Compile(Spec{ID: "allow-claude", When: `client.asn == 396982 && mcp.endpoint != "" && req.headers["x"] == "1" && client.country == "AT"`, Action: "allow"}, "mine.yaml")
	if err != nil {
		t.Fatal(err)
	}
	w := TypeWarnings([]engine.Rule{r})
	if len(w) != 1 || w[0] != `allow-claude (mine.yaml): compares mcp.endpoint (a bool) with the string "", so that part is always true, and only the rest decides` {
		t.Fatalf("%q", w)
	}
	asn, _ := Compile(Spec{ID: "asn-text", When: `client.asn == "396982"`}, "")
	if w := Warnings(asn); len(w) != 1 || !strings.Contains(w[0], "client.asn (a number) with the string \"396982\", so that part is never true") {
		t.Errorf("%q", w)
	}
	shipped, errs := LoadPaths([]string{"../../policies"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if w := TypeWarnings(shipped); len(w) > 0 {
		t.Errorf("the shipped rules: %q", w)
	}
}
