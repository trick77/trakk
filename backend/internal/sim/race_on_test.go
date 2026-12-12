//go:build race

package sim

// raceOn: -race slows the simulation and, run without the gate's go.testflags, SQLite's generated Go a hundredfold;
// the tests at the largest scale skip.
const raceOn = true
