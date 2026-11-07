package mcp

import (
	"encoding/json"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// FuzzParse: a message tempeh calls valid is JSON, and the method and tool
// tempeh reads from it are the ones a server reading keys exactly (as
// JavaScript and Python do) reads. A difference is a tool call that gets
// past allowed_tools under another name.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`,
		`[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a"}}]`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","NAME":"b"}}`,
		`{"jsonrpc":"2.0","id":7,"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x"} {}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var info engine.MCPInfo
		Parse(data, &info)
		if !info.Valid {
			return
		}
		if !json.Valid(data) {
			t.Fatalf("valid to tempeh, not JSON: %q", data)
		}
		if info.Batch || len(info.Methods) == 0 {
			return
		}
		var msg struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		// A map decodes keys exactly; the struct above would fold them.
		var m map[string]json.RawMessage
		if json.Unmarshal(data, &m) != nil || json.Unmarshal(m["method"], &msg.Method) != nil {
			t.Fatalf("valid to tempeh, no method to a server: %q", data)
		}
		if msg.Method != info.Methods[0] {
			t.Fatalf("method %q to tempeh, %q to a server", info.Methods[0], msg.Method)
		}
		if msg.Method != "tools/call" || m["params"] == nil || string(m["params"]) == "null" {
			return
		}
		var p map[string]json.RawMessage
		if json.Unmarshal(m["params"], &p) != nil {
			t.Fatalf("valid to tempeh, params not an object: %q", data)
		}
		if p["name"] != nil {
			json.Unmarshal(p["name"], &msg.Params.Name)
		}
		if len(info.Tools) != 1 || info.Tools[0] != msg.Params.Name {
			t.Fatalf("tool %q to tempeh, %q to a server", info.Tools, msg.Params.Name)
		}
	})
}
