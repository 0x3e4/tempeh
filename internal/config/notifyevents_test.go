package config

import (
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/notify"
)

// Every kind the dashboard offers and the docs name can be set.
func TestNotifyEvents(t *testing.T) {
	dir := t.TempDir()
	for _, k := range notify.Kinds {
		if _, err := loadIn(t, dir, "notify: {events: ["+k.Kind+"]}"); err != nil {
			t.Errorf("%s: %v", k.Kind, err)
		}
	}
	if _, err := loadIn(t, dir, "notify: {events: [escalation, no_such]}"); err == nil || !strings.Contains(err.Error(), `"no_such"`) || !strings.Contains(err.Error(), "page_script") {
		t.Errorf("%v", err)
	}
}
