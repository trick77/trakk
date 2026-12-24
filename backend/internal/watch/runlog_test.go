package watch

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

// Run says how many days a wake merged and how long it took, or why it failed.
func TestRun_Logs(t *testing.T) {
	for name, c := range map[string]struct {
		closed bool
		want   []string
	}{
		"merged": {want: []string{`level=INFO msg="watch merged" site_days=`, "took="}},
		"failed": {closed: true, want: []string{`level=WARN msg="watch failed, retried at the next wake" merged=0 err=`}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.req(at(d0+1, 9), "192.0.2.1")
			r.flush()
			if c.closed {
				if err := r.st.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(waittest.Context(t))
			logs := &stopWriter{stop: cancel}
			Run(ctx, r.st, Options{Now: func() time.Time { return time.UnixMilli(at(d0+3, 3)) },
				Log: slog.New(slog.NewTextHandler(logs, nil))})
			for _, want := range c.want {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("want %q in:\n%s", want, logs.String())
				}
			}
		})
	}
}
