//go:build !race

package markdown

// raceSlowdown widens the time bounds of the tests: the race detector
// makes the code several times slower.
const raceSlowdown = 1
