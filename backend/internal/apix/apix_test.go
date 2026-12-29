package apix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/trick77/ship/kit/httpx"
)

func TestWriters(t *testing.T) {
	w := httptest.NewRecorder()
	Error(w, http.StatusForbidden, "forbidden")
	if w.Code != 403 || w.Body.String() != "{\"detail\":\"forbidden\"}\n" {
		t.Errorf("Error = %d %q", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	TooMany(w, 1500*time.Millisecond)
	if w.Code != 429 || w.Header().Get("Retry-After") != "2" {
		t.Errorf("TooMany = %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	JSON(w, 200, map[string]int{"a": 1})
	if w.Body.String() != "{\"a\":1}\n" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("JSON = %q", w.Body)
	}
	w = httptest.NewRecorder()
	ServerError(w, httptest.NewRequest("GET", "/", nil), errors.New("boom"))
	if w.Code != 500 || w.Body.String() != "{\"detail\":\"internal server error\"}\n" {
		t.Errorf("ServerError = %d %q", w.Code, w.Body)
	}
}

// A client that left is no fault: no line at error, no 500 in the access log. A deadline and a failure on a live
// request are.
func TestServerErrorAccessLog(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer stop()
	for _, tt := range []struct {
		name           string
		ctx            context.Context
		msg, level     string
		status         float64
		accessLevel    string
		cancelledField any
	}{
		{"cancelled", cancelled, "request cancelled", "WARN", 499, "INFO", true},
		{"deadline", expired, "request failed", "ERROR", 500, "ERROR", nil},
		{"live", t.Context(), "request failed", "ERROR", 500, "ERROR", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })
			h := httpx.AccessLog(slog.Default(), httpx.AccessLogOptions{RoutineLevel: slog.LevelInfo})(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ServerError(w, r, errors.New("sqlite3: interrupted"))
				}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil).WithContext(tt.ctx))
			if w.Code != 500 || w.Body.String() != "{\"detail\":\"internal server error\"}\n" {
				t.Errorf("sent %d %q", w.Code, w.Body)
			}
			var lines []map[string]any
			for dec := json.NewDecoder(&logs); dec.More(); {
				var l map[string]any
				if err := dec.Decode(&l); err != nil {
					t.Fatal(err)
				}
				lines = append(lines, l)
			}
			if len(lines) != 2 {
				t.Fatalf("lines %v, want the handler's and the access log's", lines)
			}
			if l := lines[0]; l["msg"] != tt.msg || l["level"] != tt.level {
				t.Errorf("handler's line %v, want %q at %s", l, tt.msg, tt.level)
			}
			if l := lines[1]; l["msg"] != "http_request" || l["level"] != tt.accessLevel || l["status"] != tt.status ||
				l["cancelled"] != tt.cancelledField {
				t.Errorf("access line %v, want %v at %s, cancelled %v", l, tt.status, tt.accessLevel, tt.cancelledField)
			}
		})
	}
}
