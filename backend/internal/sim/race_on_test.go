//go:build race

package sim

// raceOn: -race slows the simulation and, run without the gate's go.testflags, SQLite's generated Go a hundredfold;
// the backfills shrink.
const raceOn = true
