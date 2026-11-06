package config

import (
	"os"
	"path/filepath"
	"testing"
)

// An output with spool_mb keeps its spool next to the bans, one directory
// per worker and output, unless logging.spool_dir says where.
func TestLogSpoolDir(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "tempeh.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outputs := "logging:\n  outputs:\n    - {name: loki, type: loki, url: \"http://loki.example.com:3100\", spool_mb: 64}\n    - {type: json, url: \"tcp://logs.example.com:5170\"}\n"
	write("state: {bans_file: /data/bans.json}\n" + outputs)
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Logging.Outputs[0].SpoolDir; got != filepath.Join("/data", "logspool", "loki") {
		t.Errorf("default: %q", got)
	}
	if got := c.Logging.Outputs[1].SpoolDir; got != "" {
		t.Errorf("without spool_mb: %q", got)
	}
	t.Setenv("TEMPEH_NODE", "tempeh-a")
	if c, err = Load(file); err != nil || c.Logging.Outputs[0].SpoolDir != filepath.Join("/data", "logspool", "tempeh-a", "loki") {
		t.Fatalf("a worker: %v %q", err, c.Logging.Outputs[0].SpoolDir)
	}
	write("state: {bans_file: /data/bans.json}\nlogging:\n  spool_dir: /var/spool/tempeh\n" + outputs[len("logging:\n"):])
	if c, err = Load(file); err != nil || c.Logging.Outputs[0].SpoolDir != filepath.Join("/var/spool/tempeh", "tempeh-a", "loki") {
		t.Fatalf("spool_dir: %v %q", err, c.Logging.Outputs[0].SpoolDir)
	}
}
