//go:build race

package differ

// raceEnabled says whether the race detector is on, which makes a walk
// several times slower: a test that bounds wall-clock time on a loaded
// machine bounds it only without it.
const raceEnabled = true
