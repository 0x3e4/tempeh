package sigma

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// A Sigma rule says what its detection reads, by the fields it names, with
// the request's values; a field that waits for the response says so.
func TestReads(t *testing.T) {
	r := mustCompile(t, `id: x
logsource: {category: webserver}
detection:
  sel:
    cs-method: POST
    cs-uri-query|contains: 'cmd='
  ok:
    sc-status: 404
  condition: sel and not ok`)
	req := &engine.Request{Method: "POST", Path: "/shell.php", Query: "cmd=id"}
	read := func() map[string]string {
		m := map[string]string{}
		for _, x := range engine.ReadsOf(r, req) {
			m[x.Name] = x.Value
		}
		return m
	}
	got := read()
	if len(got) != 3 || got["cs-method"] != "POST" || got["cs-uri-query"] != "[/shell.php?cmd=id, /shell.php]" ||
		got["sc-status"] != "not known yet (the response)" {
		t.Fatalf("%+v", got)
	}
	req.Status = 200
	if got := read(); got["sc-status"] != "200" {
		t.Errorf("after the response: %+v", got)
	}
}
