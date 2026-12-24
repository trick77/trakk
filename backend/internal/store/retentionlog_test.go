package store

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"
)

// stopWriter keeps the log and calls stop on every line: a loop ends at its first.
type stopWriter struct {
	bytes.Buffer
	stop func()
}

func (w *stopWriter) Write(p []byte) (int, error) {
	defer w.stop()
	return w.Buffer.Write(p)
}

// A site's wait is said once per day it stops at, and again once the site went on: a cut day warns, a day the job
// has yet to build informs.
func TestLogWaits(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	last := map[int64]PurgeWait{}
	waits := []PurgeWait{{Site: 1, Day: 20_000}, {Site: 2, Day: 20_001, Cut: true}}
	logWaits(log, last, waits)
	for _, want := range []string{`level=INFO msg="raw purge waits for the aggregate job" site_id=1 day=2024-10-04`,
		`level=WARN msg="raw purge stopped`, "site_id=2 day=2024-10-05"} {
		if strings.Count(logs.String(), want) != 1 {
			t.Errorf("want %q once in:\n%s", want, logs.String())
		}
	}
	logs.Reset()
	logWaits(log, last, waits)
	if logs.Len() != 0 {
		t.Errorf("said again:\n%s", logs.String())
	}
	logWaits(log, last, nil)
	logWaits(log, last, waits[:1])
	if strings.Count(logs.String(), "raw purge waits") != 1 {
		t.Errorf("a site that went on is not forgotten:\n%s", logs.String())
	}
}

// The start says from when the purge deletes; one that cannot record its first start says that instead.
func TestRunRetention_ArmLogged(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 30, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		closed bool
		want   string
	}{
		"armed":  {want: "raw_days=90 from=" + now.Add(PurgeGrace).Format(time.RFC3339)},
		"failed": {closed: true, want: `level=WARN msg="raw purge not armed, no raw is purged until it is" err=`},
	} {
		t.Run(name, func(t *testing.T) {
			st := open(t)
			if c.closed {
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(waittest.Context(t))
			logs := &stopWriter{stop: cancel}
			st.RunRetention(ctx, RetentionOptions{Months: 25, RawDays: 90, Now: func() time.Time { return now },
				Log: slog.New(slog.NewTextHandler(logs, nil))})
			if !strings.Contains(logs.String(), c.want) {
				t.Errorf("want %q in:\n%s", c.want, logs.String())
			}
		})
	}
}
