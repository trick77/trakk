package dispatch

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/trakk/backend/internal/alert"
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

// A channel without a sender is named once, never its URL.
func TestNew_ChannelWithoutSender(t *testing.T) {
	c := alert.Parse([]byte(`{"channels": {"phone": "ntfy://user:hunter2@ntfy.example.com/x"},
		"defaults": {"channels": ["phone"]}, "rules": [{"name": "a", "on": "error.new"}]}`), alert.Known{})
	if !c.Sending() {
		t.Fatalf("config not sending: %v", c.Faults)
	}
	var logs bytes.Buffer
	New(Options{Config: c, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if s := logs.String(); strings.Count(s, "notification channel not sendable") != 1 ||
		!strings.Contains(s, "channel.name=phone channel.service=ntfy") || strings.Contains(s, "hunter2") {
		t.Errorf("log: %s", s)
	}
}

// A failed step is a line with its error, not the end of the engine.
func TestRun_StepFailureLogged(t *testing.T) {
	r := newRig(t, `{}`)
	if err := r.st.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(waittest.Context(t))
	logs := &stopWriter{stop: cancel}
	r.e.log = slog.New(slog.NewTextHandler(logs, nil))
	r.e.Run(ctx)
	if !strings.Contains(logs.String(), `level=WARN msg="alerts step failed, retried at the next" err=`) {
		t.Errorf("log: %s", logs.String())
	}
}
