package main

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"
)

// A reload says what it cannot take up, instead of saying nothing.
func TestRestartOnly(t *testing.T) {
	old, fresh := &config.Config{}, &config.Config{}
	if got := restartOnly(old, fresh); len(got) != 0 {
		t.Fatalf("nothing changed: %v", got)
	}
	fresh.Logging.Outputs = []logship.Output{{Name: "graylog", Type: "gelf", URL: "tcp://logs.example.net:12201"}}
	fresh.Admin.Listen = ":9000"
	got := restartOnly(old, fresh)
	if len(got) != 2 || got[0] != "logging (outputs, level, format)" || got[1] != "admin.listen" {
		t.Fatalf("%v", got)
	}
}
