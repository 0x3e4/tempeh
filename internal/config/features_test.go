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
	if !c.Features.WaitingRoomOn() || !c.Features.CacheOn() || len(c.Features.Off()) != 0 {
		t.Errorf("by default: %v", c.Features.Off())
	}
	c, err = loadYAML(t, "features: {waiting_room: true, cache: true}\n")
	if err != nil || !c.Features.WaitingRoomOn() || !c.Features.CacheOn() {
		t.Fatalf("on: %v", err)
	}
	c, err = loadYAML(t, "features:\n  waiting_room: false\n")
	if err != nil || c.Features.WaitingRoomOn() || !c.Features.CacheOn() || !slices.Equal(c.Features.Off(), []string{"waiting_room"}) {
		t.Fatalf("waiting room off: %v %v", err, c.Features.Off())
	}
	c, err = loadYAML(t, "features:\n  cache: false\n")
	if err != nil || c.Features.CacheOn() || !c.Features.WaitingRoomOn() || !slices.Equal(c.Features.Off(), []string{"cache"}) {
		t.Fatalf("cache off: %v %v", err, c.Features.Off())
	}
	if _, err := loadYAML(t, "features: {waiting_rooms: false}\n"); err == nil || !strings.Contains(err.Error(), "waiting_rooms") {
		t.Errorf("an unknown feature: %v", err)
	}
	// The section of a feature off is still checked.
	if _, err := loadYAML(t, "features: {waiting_room: false}\nwaiting_room: {active: -1}\n"); err == nil || !strings.Contains(err.Error(), "waiting_room") {
		t.Errorf("waiting_room not checked: %v", err)
	}
	if _, err := loadYAML(t, "features: {cache: false}\ncache: {max_mb: -1}\n"); err == nil || !strings.Contains(err.Error(), "cache.max_mb") {
		t.Errorf("cache not checked: %v", err)
	}
	// Every name is a key of its own, and Off names it.
	for _, name := range FeatureNames {
		c, err := loadYAML(t, "features: {"+name+": false}\n")
		if err != nil || !slices.Equal(c.Features.Off(), []string{name}) {
			t.Errorf("%s: %v %v", name, err, c.Features.Off())
		}
	}
}
