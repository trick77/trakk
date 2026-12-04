//go:build race

package simcli

// raceOn: -race slows the simulation and, run without the gate's go.testflags, SQLite's generated Go a hundredfold;
// the histories shrink.
const raceOn = true
