package abuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

// scraperKey is one address of unknown requests the site answered 429 to on a day, 40 times.
func scraperKey() Key {
	return Key{Prefix: netip.MustParsePrefix("203.0.113.5/32"), ASN: 64500, Requests: 400, Unknown: 400,
		TooMany: 40}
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
	lines, served := Serve(now, rows, never.Skip)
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

// "Abusers updated" counts as expired only a listing that ran: a proposal going back to expired never did.
func TestJobCountsServedExpiries(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	rows := []store.Abuser{
		{Prefix: "203.0.113.5/32", ASN: 64500, Rule: "scraper", Evidence: "{}", Strikes: 1,
			DecidedAt: now.Add(-4 * day), ServedAt: now.Add(-3 * day), UntilAt: now.Add(-time.Minute)},
		// A relisting from before its replaced row was kept: back to expired at this pass.
		{Prefix: "203.0.113.6/32", ASN: 64500, Rule: "scraper", Evidence: "{}", Strikes: 2,
			DecidedAt: now.Add(-time.Hour)},
	}
	if err := st.WriteAbusers(ctx, rows, nil); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	j := &Job{Store: st, Read: &fakeReader{complete: true}, AllowDocs: true, Now: func() time.Time { return now },
		Log: slog.New(slog.NewTextHandler(&buf, nil))}
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "Abusers updated") || !strings.Contains(out, "expired=1 ") {
		t.Errorf("log %q", out)
	}
	got, err := st.Abusers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		if a.Live() || !a.ExpiredAt.Equal(now) {
			t.Errorf("row %+v", a)
		}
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

// A fetcher's address is never listed from its first fetch on, until it has not fetched for selfForget. Its announced
// prefix and its network are: abusers come from the same hosters.
func TestJobNeverHoldsFetchers(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	for addr, at := range map[string]time.Time{
		"203.0.113.9":  now.Add(-day),
		"198.51.100.9": now.Add(-selfForget - time.Hour),
	} {
		if err := st.NoteAbuserFetch(ctx, addr, "", at); err != nil {
			t.Fatal(err)
		}
	}
	j := &Job{Store: st, AllowDocs: true, Now: func() time.Time { return now },
		Ref: refData(t, map[int64][]string{64500: {"203.0.113.0/24"}, 64501: {"198.51.100.0/24"}})}
	never, err := j.Never(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !never.NoSelf() {
		t.Error("a recent fetcher alone ends NoSelf")
	}
	for _, c := range []struct {
		p    string
		asn  int64
		want bool
	}{
		{"203.0.113.9/32", 0, true},
		{"203.0.113.200/32", 64500, false}, // its announced prefix
		{"192.0.2.0/24", 64500, false},     // its network
		{"198.51.100.9/32", 64501, false},
	} {
		if got := never.Skip(netip.MustParsePrefix(c.p), c.asn); got != c.want {
			t.Errorf("Skip(%s, %d) = %v, want %v", c.p, c.asn, got, c.want)
		}
	}
}

// A pass lists a neighbour in an own address's announced prefix and AS: only the address itself is spared.
func TestJobListsOwnNeighbour(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	if err := st.PutSelfAddrs(ctx, []store.SelfAddr{{Addr: "203.0.113.9", Source: "iface", ASN: 64500,
		Prefix: "203.0.113.0/24", SeenAt: now}}); err != nil {
		t.Fatal(err)
	}
	own := scraperKey()
	own.Prefix = netip.MustParsePrefix("203.0.113.9/32")
	j := &Job{Store: st, Read: &fakeReader{keys: []Key{scraperKey(), own}, complete: true}, AllowDocs: true,
		Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler)}
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Abusers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Prefix != "203.0.113.5/32" || rows[0].ASN != 64500 {
		t.Errorf("rows %+v", rows)
	}
}

// In shadow mode nothing is served: the rows follow each pass's evidence, none piles up, none takes a strike.
func TestJobShadowFollowsEvidence(t *testing.T) {
	ctx := t.Context()
	st := jobStore(t)
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	rd := &fakeReader{complete: true}
	j := &Job{Store: st, Read: rd, AllowDocs: true, Now: func() time.Time { return now },
		Log: slog.New(slog.DiscardHandler)}
	key := func(n int) Key {
		k := scraperKey()
		k.Prefix = netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", n+1))
		return k
	}
	for pass := range 40 {
		rd.keys = []Key{key(pass % 5), key((pass + 2) % 5)}
		if err := j.Pass(ctx); err != nil {
			t.Fatal(err)
		}
		rows, err := st.Abusers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{rd.keys[0].Prefix.String(), rd.keys[1].Prefix.String()}
		slices.Sort(want)
		var got []string
		for _, a := range rows {
			got = append(got, a.Prefix)
			if !a.Live() || a.Strikes != 1 || !a.ServedAt.IsZero() {
				t.Errorf("pass %d: row %+v", pass, a)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("pass %d: rows %q, want %q", pass, got, want)
		}
		now = now.Add(time.Hour)
	}
}

// A fetch during a pass neither brings back a row the pass dropped nor loses the clock it started: either order, never
// a mix of both.
func TestJobServeDuringPass(t *testing.T) {
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	const gone, kept = "203.0.113.1/32", "203.0.113.2/32"
	for i := range 30 {
		ctx := t.Context()
		st := jobStore(t)
		if err := st.PutSelfAddrs(ctx, []store.SelfAddr{{Addr: "198.51.100.9", Source: "iface",
			SeenAt: now}}); err != nil {
			t.Fatal(err)
		}
		var rows []store.Abuser
		for _, p := range []string{gone, kept} {
			rows = append(rows, store.Abuser{Prefix: p, ASN: 64500, Rule: "scraper", Evidence: "{}", Strikes: 1,
				DecidedAt: now.Add(-time.Hour)})
		}
		if err := st.WriteAbusers(ctx, rows, nil); err != nil {
			t.Fatal(err)
		}
		k := scraperKey()
		k.Prefix = netip.MustParsePrefix(kept)
		j := &Job{Store: st, Read: &fakeReader{keys: []Key{k}, complete: true}, AllowDocs: true,
			Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler)}

		// The fetch arrives between the pass's read and its write, or (odd runs) races it freely; it gets a moment to
		// get through if nothing holds it.
		var wg sync.WaitGroup
		var lines []string
		var serveErr error
		fetch := func() { wg.Go(func() { lines, serveErr = j.Serve(ctx, now) }) }
		if i%2 == 0 {
			j.merging = func() {
				fetch()
				time.Sleep(20 * time.Millisecond)
			}
		} else {
			fetch()
		}
		passErr := j.Pass(ctx)
		wg.Wait()
		if passErr != nil || serveErr != nil {
			t.Fatal(passErr, serveErr)
		}

		after, err := st.Abusers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		by := map[string]store.Abuser{}
		for _, a := range after {
			by[a.Prefix] = a
		}
		g, ok := by[gone]
		if ok != slices.Contains(lines, gone) || (ok && g.ServedAt.IsZero()) {
			t.Fatalf("run %d: served %q, dropped row %+v (present %v)", i, lines, g, ok)
		}
		if c, ok := by[kept]; !ok || c.ServedAt.IsZero() || c.Evidence == "{}" || !slices.Contains(lines, kept) {
			t.Fatalf("run %d: served %q, found row %+v", i, lines, c)
		}
	}
}

// failReader fails every read.
type failReader struct{}

func (failReader) AbuseKeys(context.Context, time.Time, time.Time) ([]Key, bool, error) {
	return nil, false, errors.New("read failed")
}

// LastPass holds the latest pass: zero before one, its start and completeness, a failure's text.
func TestJobLastPass(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)
	rd := &fakeReader{keys: []Key{scraperKey()}, complete: true}
	j := &Job{Store: jobStore(t), Read: rd, AllowDocs: true, Now: func() time.Time { return now },
		Log: slog.New(slog.DiscardHandler)}
	if at, complete, msg := j.LastPass(); !at.IsZero() || complete || msg != "" {
		t.Errorf("before a pass: %v %v %q", at, complete, msg)
	}
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if at, complete, msg := j.LastPass(); !at.Equal(now) || !complete || msg != "" {
		t.Errorf("complete pass: %v %v %q", at, complete, msg)
	}

	now = now.Add(time.Hour)
	rd.complete = false
	if err := j.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if at, complete, msg := j.LastPass(); !at.Equal(now) || complete || msg != "" {
		t.Errorf("partial pass: %v %v %q", at, complete, msg)
	}

	now = now.Add(time.Hour)
	j.Read = failReader{}
	if err := j.Pass(ctx); err == nil {
		t.Fatal("failing read passed")
	}
	if at, complete, msg := j.LastPass(); !at.Equal(now) || complete || msg != "read failed" {
		t.Errorf("failed pass: %v %v %q", at, complete, msg)
	}
}
