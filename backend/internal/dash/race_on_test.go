//go:build race

package dash

// raceOn: -race slows the simulation and, run without the gate's go.testflags, SQLite's generated Go a hundredfold.
const raceOn = true
