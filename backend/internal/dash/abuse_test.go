package dash

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/trakk/backend/internal/abuse"
	"github.com/trick77/trakk/backend/internal/plancheck"
	"github.com/trick77/trakk/backend/internal/sites"
	"github.com/trick77/trakk/backend/internal/store"
)

// abuseEvent is one server request of key at ts.
func abuseEvent(ts int64, key, ua, path string, status, cls int, asn int64) store.Event {
	return store.Event{TS: ts, Source: "server", Kind: "request", Name: "document", IP: strings.TrimSuffix(key, "/64"),
		IPKey: key, UA: ua, Path: path, Template: "GET " + path, Method: "GET", Status: status, ASN: asn, Cls: cls,
		Props: "{}"}
}

// A scraper (unknown requests on two sites, its busiest day counted), a prober (server 404s on probe targets, a
// browser's user agent, pending), a person, and a key a known bot used before it went pending: each key's evidence,
// merged across the sites, a day per statement on the site's indexes.
func TestAbuseKeys(t *testing.T) {
	r, insert := exactRig(t)
	ctx := t.Context()
	plain, _ := r.s.Sites.Lookup(plainSite)
	const browser = "Mozilla/5.0 (Macintosh) Chrome/142 Safari/537.36"

	var evs []store.Event
	// 400 unknown requests a 5 s apart on the 20th (35 answered 404, 30 answered 429), 100 on the 18th (60 404s, 40
	// 429s), and 50 on the other site on the 20th (30 404s, 20 429s).
	status := func(i, notFound, tooManyFrom int) int {
		switch {
		case i < notFound:
			return 404
		case i >= tooManyFrom:
			return 429
		}
		return 200
	}
	for i := range 400 {
		evs = append(evs, abuseEvent(at("2026-11-20T10:00:00Z")+int64(i)*5000, "203.0.113.5", "curl/8", "/p",
			status(i, 35, 370), store.ClsUnknown, 64500))
	}
	for i := range 100 {
		evs = append(evs, abuseEvent(at("2026-11-18T10:00:00Z")+int64(i)*5000, "203.0.113.5", "curl/8", "/p",
			status(i, 60, 60), store.ClsUnknown, 64500))
	}
	for _, path := range []string{"/.env", "/.env?x=1", "/wp-login.php", "/missing"} {
		evs = append(evs, abuseEvent(at("2026-11-21T03:00:00Z"), "198.51.100.7", browser, path, 404,
			store.ClsPending, 64501))
	}
	evs = append(evs, abuseEvent(at("2026-11-21T04:00:00Z"), "198.51.100.7", browser, "/a", 200, store.ClsPending,
		64501))
	evs = append(evs, pageLoad(at("2026-11-21T10:00:00Z"), "h", "192.0.2.1", "CH", browser, 64502)...)
	evs = append(evs,
		abuseEvent(at("2026-11-21T10:00:00Z"), "192.0.2.9", "Googlebot/2.1", "/", 200, store.ClsBot, 15169),
		abuseEvent(at("2026-11-21T11:00:00Z"), "192.0.2.9", "Googlebot/2.1", "/", 200, store.ClsPending, 15169),
		abuseEvent(at("2026-11-21T11:00:00Z"), "2001:db8:1:2::/64", "curl/8", "/", 200, store.ClsUnknown, 0),
		// Before the window: not read.
		abuseEvent(at("2026-11-14T11:00:00Z"), "203.0.113.5", "curl/8", "/p", 200, store.ClsUnknown, 64500))
	insert(evs...)
	var other []store.Event
	for i := range 50 {
		other = append(other, abuseEvent(at("2026-11-20T12:00:00Z")+int64(i)*1000, "203.0.113.5", "curl/8", "/q",
			status(i, 30, 30), store.ClsUnknown, 64500))
	}
	for i := range other {
		other[i].SiteID = plain.ID
	}
	if err := r.s.DB.InsertEvents(ctx, other); err != nil {
		t.Fatal(err)
	}

	from, to := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), r.end
	var mu sync.Mutex
	seen := map[string][][]any{}
	traceSQL = func(q string, args []any) {
		mu.Lock()
		defer mu.Unlock()
		seen[q] = append(seen[q], append([]any(nil), args...))
	}
	t.Cleanup(func() { traceSQL = nil })
	keys, complete, err := r.s.AbuseKeys(ctx, from, to)
	traceSQL = nil
	if err != nil || !complete {
		t.Fatalf("complete %v, %v", complete, err)
	}
	by := map[string]abuse.Key{}
	for _, k := range keys {
		by[k.Prefix.String()] = k
	}
	if len(keys) != 5 {
		t.Errorf("%d keys: %+v", len(keys), keys)
	}
	// The 20th on both sites is its busiest day for 429s: 30 + 20 over the 18th's 40. Its 404s, 35 + 30 of 400 + 50,
	// stay under 30%: the 18th's 60 of 100 count. Its latest request on the other.
	if k := by["203.0.113.5/32"]; k.Requests != 550 || k.Unknown != 550 || k.TooMany != 50 || k.NotFound != 60 ||
		k.NotFoundOf != 100 || k.Protects || k.ASN != 64500 || len(k.Probes) != 0 ||
		!k.LastSeen.Equal(time.UnixMilli(at("2026-11-20T12:00:49Z"))) ||
		!slices.Equal(k.Sites, []string{plainSite, feedSite}) {
		t.Errorf("scraper %+v", k)
	}
	// Pending is a class not given yet: its requests count as unknown.
	if k := by["198.51.100.7/32"]; k.Requests != 5 || k.Unknown != 5 || k.Protects || k.ASN != 64501 ||
		!slices.Equal(k.Probes, []string{"/.env", "/wp-login.php"}) || !slices.Equal(k.Sites, []string{feedSite}) {
		t.Errorf("prober %+v", k)
	}
	if k := by["192.0.2.1/32"]; k.Requests != 1 || k.Unknown != 0 || !k.Protects {
		t.Errorf("human %+v", k)
	}
	if k := by["192.0.2.9/32"]; k.Requests != 2 || k.Unknown != 0 || !k.Protects {
		t.Errorf("bot gone pending %+v", k)
	}
	if k := by["2001:db8:1:2::/64"]; k.Prefix != netip.MustParsePrefix("2001:db8:1:2::/64") || k.Requests != 1 ||
		k.Unknown != 1 || k.Protects {
		t.Errorf("v6 %+v", k)
	}

	own := 0
	for q, calls := range seen {
		// The probes', the errors' and the known classes' statements; the actors' are the visitors table's.
		if !strings.Contains(q, "status IN (401, 403, 404)") && !strings.Contains(q, "cls IN (2, 3, 5)") &&
			!strings.Contains(q, "SUM(status = 429)") {
			continue
		}
		own++
		for _, args := range calls {
			plan, err := plancheck.Explain(ctx, r.s.DB.DB, q, args...)
			if err != nil {
				t.Fatal(err)
			}
			if p := plancheck.Problem(q, plan); p != "" {
				t.Errorf("%s: %s", p, strings.Join(strings.Fields(q), " "))
			}
			if lo, hi := args[1].(int64), args[2].(int64); hi-lo > dayMS {
				t.Errorf("a statement over %d ms: %s", hi-lo, strings.Join(strings.Fields(q), " "))
			}
		}
	}
	if own != 3 {
		t.Errorf("%d own statements", own)
	}

	// The size cap took a day's per-address rows, its raw still there: the day is read from raw.
	if err := r.s.DB.BeginAggDay(ctx, plain.ID, at("2026-11-20T00:00:00Z")/dayMS); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.DB.DB.Exec(`UPDATE agg_day SET addrs_cut = 1 WHERE site_id = ?`, plain.ID); err != nil {
		t.Fatal(err)
	}
	keys, complete, err = r.s.AbuseKeys(ctx, from, to)
	if err != nil || !complete {
		t.Fatalf("addrs cut, raw there: complete %v, %v", complete, err)
	}
	for _, k := range keys {
		if k.Prefix.String() == "203.0.113.5/32" && (k.Requests != 550 || k.TooMany != 50 || k.NotFound != 60 ||
			!slices.Equal(k.Sites, []string{plainSite, feedSite})) {
			t.Errorf("addrs cut, raw there: scraper %+v", k)
		}
	}
	// Its raw gone as well: a person there is no longer seen.
	if _, err := r.s.DB.DB.Exec(`UPDATE agg_day SET raw = 0 WHERE site_id = ?`, plain.ID); err != nil {
		t.Fatal(err)
	}
	if _, complete, err := r.s.AbuseKeys(ctx, from, to); err != nil || complete {
		t.Errorf("addrs cut, raw gone: complete %v, %v", complete, err)
	}
}

// A scraper whose latest requests are not classed yet stays a suspect: pending counts as unknown, the piece read today
// included.
func TestAbuseKeysPendingToday(t *testing.T) {
	r, insert := exactRig(t)
	ctx := t.Context()
	var evs []store.Event
	for i := range 400 {
		evs = append(evs, abuseEvent(at("2026-11-21T10:00:00Z")+int64(i)*5000, "203.0.113.5", "curl/8", "/p",
			200, store.ClsUnknown, 64500))
	}
	for i := range 20 {
		evs = append(evs, abuseEvent(at("2026-11-22T12:00:00Z")+int64(i)*1000, "203.0.113.5", "curl/8", "/p",
			200, store.ClsPending, 64500))
	}
	insert(evs...)
	keys, complete, err := r.s.AbuseKeys(ctx, time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), r.end)
	if err != nil || !complete || len(keys) != 1 {
		t.Fatalf("keys %+v, complete %v, %v", keys, complete, err)
	}
	if k := keys[0]; k.Requests != 420 || k.Unknown != 420 || k.TooMany != 0 || k.NotFound != 0 || k.Protects {
		t.Errorf("key %+v", k)
	}
}

// A key's errors are summed over the sites per UTC day: 10 429s and 50 404s of 150 on each of four sites the 20th
// beat one site's 30 429s and 50 404s of 80 the 19th, both days at 30% or more. A browser's event never counts.
func TestAbuseKeysErrorsAcrossSites(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	domains := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	var rows []store.Site
	for _, d := range domains {
		rows = append(rows, store.Site{Domain: d, Kind: "site", Product: d, PathRules: "[]"})
	}
	ids, err := st.SyncSites(ctx, rows)
	if err != nil {
		t.Fatal(err)
	}
	all, err := st.Sites(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := sites.New(all)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{DB: st, Sites: reg, RetentionMonths: 25}
	for n, d := range domains {
		var evs []store.Event
		for i := range 150 {
			status := 200
			switch {
			case i < 10:
				status = 429
			case i < 60:
				status = 404
			}
			ev := abuseEvent(at("2026-11-20T10:00:00Z")+int64(n)*3_600_000+int64(i)*1000, "203.0.113.5", "curl/8",
				"/p", status, store.ClsUnknown, 64500)
			ev.SiteID = ids[d].ID
			evs = append(evs, ev)
		}
		if n == 0 {
			for i := range 80 {
				status := 404
				if i < 30 {
					status = 429
				}
				ev := abuseEvent(at("2026-11-19T10:00:00Z")+int64(i)*1000, "203.0.113.5", "curl/8", "/p", status,
					store.ClsUnknown, 64500)
				ev.SiteID = ids[d].ID
				evs = append(evs, ev)
				// A browser's event of the same key: never a server answer.
				ev.Source, ev.TS = "browser", ev.TS+500
				evs = append(evs, ev)
			}
		}
		if err := st.InsertEvents(ctx, evs); err != nil {
			t.Fatal(err)
		}
	}
	keys, complete, err := s.AbuseKeys(ctx, time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), rigEnd)
	if err != nil || !complete || len(keys) != 1 {
		t.Fatalf("keys %+v, complete %v, %v", keys, complete, err)
	}
	if k := keys[0]; k.TooMany != 40 || k.NotFound != 200 || k.NotFoundOf != 600 || !slices.Equal(k.Sites, domains) {
		t.Errorf("key %+v", k)
	}
}

// A day whose 404s are at least 30% of its served requests beats a day with more 404s under 30%: 60 of 100 the 18th
// over 70 of 1000 the 20th, so the key's 404s qualify.
func TestAbuseKeysNotFoundShare(t *testing.T) {
	r, insert := exactRig(t)
	var evs []store.Event
	for i := range 1000 {
		status := 200
		if i < 70 {
			status = 404
		}
		evs = append(evs, abuseEvent(at("2026-11-20T10:00:00Z")+int64(i)*1000, "203.0.113.5", "curl/8", "/p",
			status, store.ClsUnknown, 64500))
	}
	for i := range 100 {
		status := 200
		if i < 60 {
			status = 404
		}
		evs = append(evs, abuseEvent(at("2026-11-18T10:00:00Z")+int64(i)*1000, "203.0.113.5", "curl/8", "/p",
			status, store.ClsUnknown, 64500))
	}
	insert(evs...)
	keys, complete, err := r.s.AbuseKeys(t.Context(), time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), r.end)
	if err != nil || !complete || len(keys) != 1 {
		t.Fatalf("keys %+v, complete %v, %v", keys, complete, err)
	}
	if k := keys[0]; k.NotFound != 60 || k.NotFoundOf != 100 {
		t.Errorf("key %+v", k)
	}
}
