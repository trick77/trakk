package abuse

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/trick77/trakk/backend/internal/store"
)

// fakeReader answers every read with its keys.
type fakeReader struct {
	keys     []Key
	complete bool
	from, to time.Time
}

func (f *fakeReader) AbuseKeys(_ context.Context, from, to time.Time) ([]Key, bool, error) {
	f.from, f.to = from, to
	return f.keys, f.complete, nil
}

func jobStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// scraperKey is one address with a blockable day of unknown requests.
func scraperKey() Key {
	return Key{Prefix: netip.MustParsePrefix("203.0.113.5/32"), ASN: 64500, Requests: 400, Unknown: 400,
		PeakDay: 400, PeakMS: 2000 * 1000}
}

// A pass lists a scraper (no reference data: no kinds, no announced prefixes, no bots); once served and its time
// over, the next pass expires it.
func TestJobListsAndExpires(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	rd := &fakeReader{keys: []Key{scraperKey()}, complete: true}
	j := &Job{Store: st, Read: rd, AllowDocs: true, Now: func() time.Time { return now },
		Log: slog.New(slog.DiscardHandler)}
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC); !rd.from.Equal(want) || !rd.to.Equal(now) {
		t.Errorf("window %v to %v", rd.from, rd.to)
	}
	rows, err := st.Abusers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Prefix != "203.0.113.5/32" || rows[0].Rule != "scraper" || rows[0].Strikes != 1 ||
		!rows[0].Live() || rows[0].ASN != 64500 {
		t.Fatalf("rows %+v", rows)
	}

	never, err := j.Never(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lines, served := Serve(now, rows, never.Blocks)
	if len(lines) != 1 || len(served) != 1 {
		t.Fatalf("served %v %+v", lines, served)
	}
	if err := st.WriteAbusers(ctx, served, nil); err != nil {
		t.Fatal(err)
	}

	// Its time over, the scraper gone quiet.
	rd.keys = nil
	now = served[0].UntilAt.Add(time.Minute)
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err = st.Abusers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Live() || !rows[0].ExpiredAt.Equal(now.Truncate(time.Millisecond)) {
		t.Errorf("after expiry %+v", rows)
	}
}

// A partial read lists nothing new.
func TestJobPartialAddsNothing(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	j := &Job{Store: st, Read: &fakeReader{keys: []Key{scraperKey()}}, AllowDocs: true,
		Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler)}
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err := st.Abusers(ctx); err != nil || len(rows) != 0 {
		t.Errorf("rows %+v, %v", rows, err)
	}
}

// Without AllowDocs the documentation ranges are never listed.
func TestJobNeverListsReserved(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	j := &Job{Store: st, Read: &fakeReader{keys: []Key{scraperKey()}, complete: true},
		Log: slog.New(slog.DiscardHandler)}
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err := st.Abusers(ctx); err != nil || len(rows) != 0 {
		t.Errorf("rows %+v, %v", rows, err)
	}
}
