package config

import (
	"slices"
	"strings"
	"testing"
)

// features: every feature is on unless set false; an unknown one is an
// error; the section of one turned off is still checked.
func TestFeatures(t *testing.T) {
	c, err := loadYAML(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Features.WaitingRoomOn() || len(c.Features.Off()) != 0 {
		t.Errorf("by default: %v %v", c.Features.WaitingRoomOn(), c.Features.Off())
	}
	c, err = loadYAML(t, "features: {waiting_room: true}\n")
	if err != nil || !c.Features.WaitingRoomOn() {
		t.Fatalf("on: %v", err)
	}
	c, err = loadYAML(t, "features:\n  waiting_room: false\n")
	if err != nil || c.Features.WaitingRoomOn() || !slices.Equal(c.Features.Off(), []string{"waiting_room"}) {
		t.Fatalf("off: %v %v", err, c.Features.Off())
	}
	if _, err := loadYAML(t, "features: {waiting_rooms: false}\n"); err == nil || !strings.Contains(err.Error(), "waiting_rooms") {
		t.Errorf("an unknown feature: %v", err)
	}
	if _, err := loadYAML(t, "features: {waiting_room: false}\nwaiting_room: {active: -1}\n"); err == nil || !strings.Contains(err.Error(), "waiting_room") {
		t.Errorf("the section of a feature off is not checked: %v", err)
	}
	for _, name := range FeatureNames {
		if name != "waiting_room" {
			t.Errorf("a feature without a test: %s", name)
		}
	}
}
