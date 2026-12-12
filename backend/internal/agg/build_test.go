package agg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/trakk/backend/internal/classify"
	"github.com/trick77/trakk/backend/internal/plancheck"
	"github.com/trick77/trakk/backend/internal/sim"
	"github.com/trick77/trakk/backend/internal/store"
)

var anchor = time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "trakk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// history is a classified simulator history on the default sites: people, crawlers, the API walker and a scan wave,
// so every class, both parts and the server dimensions have rows.
var history = sync.OnceValues(func() (string, error) {
	dir, err := tempDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "trakk.db")
	st, err := store.Open(ctxBackground(), path)
	if err != nil {
		return "", err
	}
	defer func() { _ = st.Close() }()
	_, _, err = sim.History(ctxBackground(), st, sim.HistoryOptions{Seed: 7, Anchor: anchor, Days: 3, Scale: 1.5,
		Scenarios: "api-walker,scan-wave", Classify: true})
	return path, err
})

// historyCopy is a fresh copy of the history for one test.
func historyCopy(t *testing.T) *store.Store {
	t.Helper()
	src, err := history()
	if err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	// ATTACH holds for one connection only.
	conn, err := st.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, q := range []string{`ATTACH DATABASE '` + src + `' AS src`, `INSERT INTO site SELECT * FROM src.site`,
		`INSERT INTO event SELECT * FROM src.event`, `INSERT INTO actor_class SELECT * FROM src.actor_class`,
		`DETACH DATABASE src`} {
		if _, err := conn.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

var historyDir string

func tempDir() (string, error) {
	d, err := os.MkdirTemp("", "trakk-agg-")
	historyDir = d
	return d, err
}

func ctxBackground() context.Context { return context.Background() }

func TestMain(m *testing.M) {
	code := m.Run()
	if historyDir != "" {
		_ = os.RemoveAll(historyDir)
	}
	os.Exit(code)
}

type siteDay struct{ site, day int64 }

// siteDays are every site-day with events, oldest first.
func siteDays(t *testing.T, st *store.Store) []siteDay {
	t.Helper()
	rows, err := st.DB.QueryContext(t.Context(), `SELECT DISTINCT site_id, ts / 86400000 FROM event ORDER BY 2, 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []siteDay
	for rows.Next() {
		var sd siteDay
		if err := rows.Scan(&sd.site, &sd.day); err != nil {
			t.Fatal(err)
		}
		out = append(out, sd)
	}
	return out
}

func buildAll(t *testing.T, st *store.Store, k int) []siteDay {
	t.Helper()
	b := &Builder{Store: st, K: k}
	sds := siteDays(t, st)
	for _, sd := range sds {
		if clean, err := b.BuildDay(t.Context(), sd.site, sd.day); err != nil || !clean {
			t.Fatalf("build %v: clean %v, %v", sd, clean, err)
		}
	}
	return sds
}

// insert writes events through the store, as the batch writer does.
func insert(t *testing.T, st *store.Store, evs ...store.Event) {
	t.Helper()
	if err := st.InsertEvents(t.Context(), evs); err != nil {
		t.Fatal(err)
	}
}

func site(t *testing.T, st *store.Store) int64 {
	t.Helper()
	rows, err := st.SyncSites(t.Context(), []store.Site{{Domain: "a.example.com", Kind: "site", PathRules: "[]"}})
	if err != nil {
		t.Fatal(err)
	}
	return rows["a.example.com"].ID
}

// A key with people's and automated rows on one day is a row per part; a session in both parts counts in each, and a
// session crossing midnight is carried within its part.
func TestBuild_MixedParts(t *testing.T) {
	st := openStore(t)
	id := site(t, st)
	day := anchor.UnixMilli()/dayMS - 5
	t0 := day * dayMS
	ev := func(ts int64, kind string, cls int, sid, src string) store.Event {
		return store.Event{SiteID: id, TS: ts, Source: src, Kind: kind, Visitor: "v1", SID: sid, IP: "192.0.2.7",
			IPKey: "192.0.2.7", UA: "Mozilla/5.0 Firefox/140.0", Cls: cls, Template: "/", Country: "CH", ASN: 64500}
	}
	insert(t, st,
		ev(t0-1000, "page_view", 1, "s0", "browser"), // the day before, carried into day
		ev(t0+1000, "page_view", 1, "s0", "browser"),
		ev(t0+2000, "page_view", 1, "s1", "browser"),
		ev(t0+3000, "custom", 2, "s1", "browser"), // the same session, stamped bot
		ev(t0+4000, "request", 0, "", "server"),   // pending: automated part, cls 4 in agg_hour
	)
	b := &Builder{Store: st}
	for _, d := range []int64{day - 1, day} {
		if _, err := b.BuildDay(t.Context(), id, d); err != nil {
			t.Fatal(err)
		}
	}
	got := map[int]store.AggAddr{}
	rows, err := st.DB.Query(`SELECT part, events, sessions, carried, human, browser, cls FROM agg_addr
		WHERE site_id = ? AND day = ?`, id, day)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a store.AggAddr
		if err := rows.Scan(&a.Part, &a.Events, &a.Sessions, &a.Carried, &a.Human, &a.Browser, &a.Cls); err != nil {
			t.Fatal(err)
		}
		got[a.Part] = a
	}
	_ = rows.Close()
	if p := got[1]; p.Events != 2 || p.Sessions != 2 || p.Carried != 1 || !p.Human || !p.Browser || p.Cls != 1 {
		t.Errorf("people's part = %+v", p)
	}
	if p := got[2]; p.Events != 2 || p.Sessions != 1 || p.Carried != 0 || p.Human || !p.Browser || p.Cls != 0 {
		t.Errorf("automated part = %+v", p)
	}
	var cls4, pages1, pages2 int64
	if err := st.DB.QueryRow(`SELECT requests FROM agg_hour WHERE site_id = ? AND hour = ? AND cls = 4`, id,
		t0/hourMS).Scan(&cls4); err != nil || cls4 != 1 {
		t.Errorf("pending request in cls 4: %d, %v", cls4, err)
	}
	if err := st.DB.QueryRow(`SELECT SUM(part = 1), SUM(part = 2) FROM agg_list WHERE site_id = ? AND dim = 'events'
		AND day = ?`, id, day).Scan(&pages1, &pages2); err != nil || pages1 != 0 || pages2 != 1 {
		t.Errorf("events rows per part: %d, %d, %v", pages1, pages2, err)
	}

	// What people experienced: the hours keep every class's, the lists people's only; a named bot's requests in the
	// automated part.
	exp := func(ts int64, kind, name string, cls int, props string) store.Event {
		return store.Event{SiteID: id, TS: ts, Source: "browser", Kind: kind, Name: name, Visitor: "v2", SID: "s2",
			IP: "192.0.2.17", IPKey: "192.0.2.17", Cls: cls, Template: "/", Props: props}
	}
	insert(t, st,
		exp(t0+5000, "engagement", "", 1, `{"p":{"ms":1200}}`),
		exp(t0+5001, "engagement", "", 2, `{"p":{"ms":800}}`),
		exp(t0+5002, "vital", "LCP", 1, `{"p":{"name":"LCP","value":1500,"v":2}}`),
		exp(t0+5003, "vital", "LCP", 2, `{"p":{"name":"LCP","value":2500,"v":2}}`),
		store.Event{SiteID: id, TS: t0 + 5004, Source: "server", Kind: "request", IP: "192.0.2.18", IPKey: "192.0.2.18",
			Template: "/", Status: 403, Cls: store.ClsBot, Svc: "Examplebot"},
	)
	if clean, err := b.BuildDay(t.Context(), id, day); err != nil || !clean {
		t.Fatalf("rebuild: clean %v, %v", clean, err)
	}
	hourly := map[int][2]int64{}
	rows, err = st.DB.Query(`SELECT cls, engaged, v_lcp FROM agg_hour WHERE site_id = ? AND hour = ?`, id, t0/hourMS)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cls int
		var engaged int64
		var lcp []byte
		if err := rows.Scan(&cls, &engaged, &lcp); err != nil {
			t.Fatal(err)
		}
		var h Hist
		if err := h.AddEncoded(lcp); err != nil {
			t.Fatal(err)
		}
		hourly[cls] = [2]int64{engaged, h.Count()}
	}
	_ = rows.Close()
	if hourly[1] != [2]int64{1200, 1} || hourly[2] != [2]int64{800, 1} {
		t.Errorf("hourly engaged and LCP samples by class: %v", hourly)
	}
	var lists []string
	rows, err = st.DB.Query(`SELECT dim, part, key, sub, a, b FROM agg_list WHERE site_id = ? AND day = ?
		AND dim IN ('engaged', 'vital_lcp', 'services') ORDER BY dim, part`, id, day)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var dim, key, sub string
		var part int
		var sumA, sumB int64
		if err := rows.Scan(&dim, &part, &key, &sub, &sumA, &sumB); err != nil {
			t.Fatal(err)
		}
		lists = append(lists, fmt.Sprint(dim, " ", part, " ", key, " ", sub, " ", sumA, " ", sumB))
	}
	_ = rows.Close()
	expected := []string{"engaged 1 /  1200 2", "services 2 Examplebot bot 1 1", "vital_lcp 1 /  1 0"}
	if !slices.Equal(lists, expected) {
		t.Errorf("lists %q, want %q", lists, expected)
	}
}

// A day whose raw is gone keeps its rows, and the day after it keeps its stored carried sessions.
func TestBuild_NoRaw(t *testing.T) {
	st := openStore(t)
	id := site(t, st)
	day := anchor.UnixMilli()/dayMS - 5
	t0 := day * dayMS
	insert(t, st,
		store.Event{SiteID: id, TS: t0 - 1000, Source: "browser", Kind: "page_view", Visitor: "v", SID: "s",
			IP: "192.0.2.8", IPKey: "192.0.2.8", Cls: 1},
		store.Event{SiteID: id, TS: t0 + 1000, Source: "browser", Kind: "page_view", Visitor: "v", SID: "s",
			IP: "192.0.2.8", IPKey: "192.0.2.8", Cls: 1},
		store.Event{SiteID: id, TS: t0 - 500, Source: "browser", Kind: "engagement", Visitor: "v", SID: "s",
			IP: "192.0.2.8", IPKey: "192.0.2.8", Cls: 1, Props: `{"p":{"ms":400}}`},
		store.Event{SiteID: id, TS: t0 - 400, Source: "browser", Kind: "vital", Name: "INP", Visitor: "v", SID: "s",
			IP: "192.0.2.8", IPKey: "192.0.2.8", Cls: 1, Props: `{"p":{"name":"INP","value":80,"v":2}}`})
	b := &Builder{Store: st}
	for _, d := range []int64{day - 1, day} {
		if _, err := b.BuildDay(t.Context(), id, d); err != nil {
			t.Fatal(err)
		}
	}
	// The purge, by hand: the day before's raw goes.
	if _, err := st.DB.Exec(`DELETE FROM event WHERE ts < ?`, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(`UPDATE agg_day SET raw = 0, dirty = 1 WHERE site_id = ? AND day = ?`, id, day-1); err != nil {
		t.Fatal(err)
	}
	for _, d := range []int64{day - 1, day} {
		if clean, err := b.BuildDay(t.Context(), id, d); err != nil || !clean {
			t.Fatalf("day %d: clean %v, %v", d, clean, err)
		}
	}
	var views, carried int64
	var dirty int
	if err := st.DB.QueryRow(`SELECT views FROM agg_addr WHERE site_id = ? AND day = ?`, id, day-1).
		Scan(&views); err != nil || views != 1 {
		t.Errorf("purged day's row: %d views, %v", views, err)
	}
	if err := st.DB.QueryRow(`SELECT dirty FROM agg_day WHERE site_id = ? AND day = ?`, id, day-1).
		Scan(&dirty); err != nil || dirty != 0 {
		t.Errorf("purged day dirty = %d, %v", dirty, err)
	}
	if err := st.DB.QueryRow(`SELECT carried FROM agg_addr WHERE site_id = ? AND day = ?`, id, day).
		Scan(&carried); err != nil || carried != 1 {
		t.Errorf("carried after the day before's purge = %d, %v", carried, err)
	}
	// Its experience stands: the hour's and the lists'.
	var engaged, listed, samples int64
	var inp []byte
	if err := st.DB.QueryRow(`SELECT engaged, v_inp FROM agg_hour WHERE site_id = ? AND hour = ?`, id,
		(t0-500)/hourMS).Scan(&engaged, &inp); err != nil || engaged != 400 || inp == nil {
		t.Errorf("purged day's hour: engaged %d, INP %x, %v", engaged, inp, err)
	}
	if err := st.DB.QueryRow(`SELECT SUM(CASE dim WHEN 'engaged' THEN a END), SUM(CASE dim WHEN 'vital_inp' THEN a END)
		FROM agg_list WHERE site_id = ? AND day = ?`, id, day-1).Scan(&listed, &samples); err != nil || listed != 400 ||
		samples != 1 {
		t.Errorf("purged day's lists: engaged %d, INP samples %d, %v", listed, samples, err)
	}
}

// TestBuild_Plans checks every statement the builder reads with: none may scan event or an aggregate table, and the
// day's read comes in index order, without a sort.
func TestBuild_Plans(t *testing.T) {
	st := historyOrEmpty(t)
	var mu sync.Mutex
	seen := map[string][]any{}
	TraceSQL = func(q string, args []any) {
		mu.Lock()
		defer mu.Unlock()
		seen[q] = append([]any(nil), args...)
	}
	t.Cleanup(func() { TraceSQL = nil })
	buildAll(t, st, TopK)
	if len(seen) < 2 {
		t.Fatalf("%d statements traced", len(seen))
	}
	// Without a bot list a build first asks whether the day waits.
	noList := &Builder{Store: st, Name: func(context.Context, int64, int64) (int64, error) {
		return 0, classify.ErrNoBotList
	}}
	for _, sd := range siteDays(t, st) {
		if _, err := noList.BuildDay(t.Context(), sd.site, sd.day); err != nil && !errors.Is(err, classify.ErrNoBotList) {
			t.Fatal(err)
		}
	}
	asked := false
	for q := range seen {
		asked = asked || strings.Contains(q, "cls IN (?, ?)")
	}
	if !asked {
		t.Error("no ask for the day's bots traced")
	}
	// The day's read takes the experience's fields, never props whole: a day's props are most of its bytes.
	read := false
	for q := range seen {
		read = read || strings.Contains(q, EngagedSQL) && strings.Contains(q, VitalValueSQL) &&
			strings.Contains(q, VitalVerSQL) && strings.Contains(q, " svc,")
		if strings.Count(q, "props") != strings.Count(q, "(props, ")+strings.Count(q, "json_valid(props)") {
			t.Errorf("props read whole: %s", q)
		}
	}
	if !read {
		t.Error("no read of the experience's fields traced")
	}
	for q, args := range seen {
		plan, err := plancheck.Explain(t.Context(), st.DB, q, args...)
		if err != nil {
			t.Fatal(err)
		}
		if p := plancheck.Problem(q, plan); p != "" || strings.Contains(strings.Join(plan, "\n"), "TEMP B-TREE") {
			t.Errorf("plan of %s: %s\n%s", q, p, strings.Join(plan, "\n"))
		}
	}
}

// A day's names are given before every build reads it: the build names a bot without one and takes a stray name off a
// person and comes out clean in the same call. A day named already moves no version, one whose names the list changed
// takes the new ones without requeueing the next day, a bot the list names nobody asks once a build, and the job's
// passes end. A nil hook builds as stored.
func TestBuild_NamesBeforeFreezing(t *testing.T) {
	day := anchor.UnixMilli()/dayMS - 5
	t0 := day * dayMS
	req := func(id, ts int64, ip string, cls, status int, svc string) store.Event {
		return store.Event{SiteID: id, TS: ts, Source: "server", Kind: "request", IP: ip, IPKey: ip, UA: "Examplebot/1",
			Template: "/", Status: status, Cls: cls, Svc: svc}
	}
	rows := func(id int64) []store.Event {
		return []store.Event{
			req(id, t0+1000, "192.0.2.50", store.ClsBot, 200, ""),
			req(id, t0+2000, "192.0.2.50", store.ClsBot, 404, ""),
			req(id, t0+3000, "192.0.2.60", store.ClsMonitor, 200, ""),
			req(id, t0+4000, "192.0.2.70", store.ClsHuman, 200, "Stale"),
		}
	}
	names := map[string]string{"192.0.2.50": "Examplebot", "192.0.2.60": "Examplemonitor"}
	services := func(st *store.Store, id int64) string {
		t.Helper()
		r, err := st.DB.Query(`SELECT key, sub, a, b FROM agg_list WHERE site_id = ? AND dim = 'services' AND day = ?
			ORDER BY key`, id, day)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		var out []string
		for r.Next() {
			var key, sub string
			var a, b int64
			if err := r.Scan(&key, &sub, &a, &b); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(key, " ", sub, " ", a, " ", b))
		}
		return strings.Join(out, ", ")
	}
	version := func(st *store.Store, id int64) int64 {
		t.Helper()
		days, err := st.AggDays(t.Context(), id, day, day)
		if err != nil {
			t.Fatal(err)
		}
		return days[day].Version
	}

	st := openStore(t)
	id := site(t, st)
	insert(t, st, rows(id)...)
	var calls int
	b := &Builder{Store: st, Name: func(ctx context.Context, site, day int64) (int64, error) {
		calls++
		return st.NameSvcDay(ctx, site, day, func(ip, _ string, _ int) string { return names[ip] })
	}}
	if clean, err := b.BuildDay(t.Context(), id, day); err != nil || !clean || calls != 1 {
		t.Fatalf("named build: clean %v, %d calls, %v", clean, calls, err)
	}
	const want = "Examplebot bot 2 1, Examplemonitor monitor 1 0"
	if got := services(st, id); got != want {
		t.Errorf("services %q, want %q", got, want)
	}
	v := version(st, id)
	if clean, err := b.BuildDay(t.Context(), id, day); err != nil || !clean || calls != 2 || version(st, id) != v {
		t.Errorf("named day rebuilt: clean %v, %d calls, version %d → %d, %v", clean, calls, v, version(st, id), err)
	}

	// A list that renames a service: a day whose bots all carry the old name takes the new one, and the next day,
	// whose carried sessions a name does not change, stays clean.
	insert(t, st, store.Event{SiteID: id, TS: t0 + dayMS + 1000, Source: "browser", Kind: "page_view", Visitor: "v",
		SID: "s", IP: "192.0.2.9", IPKey: "192.0.2.9", Cls: store.ClsHuman})
	if clean, err := (&Builder{Store: st}).BuildDay(t.Context(), id, day+1); err != nil || !clean {
		t.Fatalf("next day: clean %v, %v", clean, err)
	}
	names["192.0.2.50"] = "Renamedbot"
	if clean, err := b.BuildDay(t.Context(), id, day); err != nil || !clean || calls != 3 {
		t.Errorf("renamed build: clean %v, %d calls, %v", clean, calls, err)
	}
	const renamed = "Examplemonitor monitor 1 0, Renamedbot bot 2 1"
	if got := services(st, id); got != renamed {
		t.Errorf("services %q, want %q", got, renamed)
	}
	if days, err := st.AggDays(t.Context(), id, day+1, day+1); err != nil || !days[day+1].BuiltBy(Version) {
		t.Errorf("next day after a renaming: %+v, %v", days[day+1], err)
	}

	// A bot the list names nobody: the hook once a build, nothing changed, nothing read again.
	insert(t, st, req(id, t0+5000, "192.0.2.80", store.ClsBot, 200, ""))
	v = version(st, id)
	for i := range 2 {
		if clean, err := b.BuildDay(t.Context(), id, day); err != nil || !clean || calls != 4+i || version(st, id) != v {
			t.Errorf("build %d: clean %v, %d calls, version %d → %d, %v", i, clean, calls, v, version(st, id), err)
		}
	}
	if got := services(st, id); got != renamed {
		t.Errorf("services %q, want %q", got, renamed)
	}
	// The job: every day of it built, then nothing left.
	if _, err := st.DB.Exec(`UPDATE agg_day SET dirty = 1`); err != nil {
		t.Fatal(err)
	}
	j := &job{b: b, log: slog.New(slog.DiscardHandler)}
	if _, err := j.passes(t.Context(), anchor.UnixMilli()/dayMS, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := j.pass(t.Context(), anchor.UnixMilli()/dayMS); err != nil || n != 0 {
		t.Errorf("a pass after: %d built, %v", n, err)
	}

	// No hook: the names as stored.
	bare := openStore(t)
	bid := site(t, bare)
	insert(t, bare, rows(bid)...)
	if clean, err := (&Builder{Store: bare}).BuildDay(t.Context(), bid, day); err != nil || !clean {
		t.Fatalf("bare build: clean %v, %v", clean, err)
	}
	if got := services(bare, bid); got != "Stale bot 1 0" {
		t.Errorf("services without naming %q", got)
	}
}

// historyOrEmpty is the simulator history, or under -short a handful of rows.
func historyOrEmpty(t *testing.T) *store.Store {
	t.Helper()
	if !testing.Short() {
		return historyCopy(t)
	}
	st := openStore(t)
	id := site(t, st)
	insert(t, st, store.Event{SiteID: id, TS: anchor.UnixMilli(), Source: "browser", Kind: "page_view",
		Visitor: "v", SID: "s", IP: "192.0.2.9", IPKey: "192.0.2.9", Cls: 1})
	return st
}
