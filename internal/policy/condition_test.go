package policy

import (
	"strings"
	"testing"
)

func TestConditions(t *testing.T) {
	act := map[string]any{
		"req":    map[string]any{"ip": "10.0.0.7", "method": "GET", "path_normalized": "/api/x", "headers": map[string]string{"x-beta": "1"}},
		"client": map[string]any{"country": "AT", "onion": false},
		"tls":    map[string]any{"present": true},
	}
	for expr, want := range map[string]bool{
		`req.method == "GET"`: true,
		`"x-beta" in req.headers && req.headers["x-beta"] == "1"`: true,
		`cidr("10.0.0.0/8").containsIP(req.ip)`:                   true,
		`client.country in ["DE", "CH"]`:                          false,
		`req["method"] == "GET" && tls.present`:                   true,
		`has(req.path_normalized) && !client.onion`:               true,
	} {
		c, err := CompileCondition(expr)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		if got, err := c.Match(act); err != nil || got != want {
			t.Errorf("%s = %v %v, want %v", expr, got, err, want)
		}
	}
	for expr, want := range map[string]string{
		`client.penalty > 3`:     "client.penalty",
		`req.cost > 3`:           "req.cost",
		`req["backend"] == "x"`:  "req.backend",
		`swarm.rate_1m > 3`:      "undeclared",
		`size(client) > 1`:       "by name",
		`req[req.method] == "x"`: "by name",
		` `:                      "empty",
	} {
		if _, err := CompileCondition(expr); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", expr, err, want)
		}
	}
}
