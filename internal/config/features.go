package config

// Features turns whole features of tempeh off, each with false; one not
// named is on, as before there was this section. A feature turned off does
// not run, the dashboard does not show it, and the admin API, the MCP
// tools and tempeh ctl refuse it. Its own section is still checked, so
// turning it on again finds it as written. Set only in tempeh.yaml, by
// hand: a restore and the workers' config stream leave it as it is.
// Applied on reload.
type Features struct {
	// WaitingRoom: rooms by hand (the guard's waiting room), by load
	// (waiting_room.auto), by event (waiting_room.events) and per path
	// (waiting_room.rooms).
	WaitingRoom *bool `yaml:"waiting_room"`
	// Cache: the response cache of cache.hosts, its purges and what it
	// keeps.
	Cache *bool `yaml:"cache"`
}

// FeatureNames are the keys of features, as the dashboard and the docs
// name them.
var FeatureNames = []string{"waiting_room", "cache"}

func on(b *bool) bool { return b == nil || *b }

// WaitingRoomOn reports whether the waiting room may run.
func (f Features) WaitingRoomOn() bool { return on(f.WaitingRoom) }

// CacheOn reports whether the response cache may run.
func (f Features) CacheOn() bool { return on(f.Cache) }

// Off is the keys of the features turned off.
func (f Features) Off() []string {
	out := []string{}
	for i, ok := range []bool{f.WaitingRoomOn(), f.CacheOn()} {
		if !ok {
			out = append(out, FeatureNames[i])
		}
	}
	return out
}
