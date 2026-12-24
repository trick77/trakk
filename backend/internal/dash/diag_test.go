package dash

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/trakk/backend/internal/classify"
	"github.com/trick77/trakk/backend/internal/store"
)

const (
	diagAddr = "203.0.113.7"
	diagUA   = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)

// diagRig is an empty dashboard with a classifier on its clock.
func diagRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, 0, 0, nil)
	r.s.Classifier = &classify.Classifier{DB: r.s.DB, Sites: r.s.Sites, Now: r.s.Now}
	return r
}

func (r *rig) addEvents(t *testing.T, evs ...store.Event) {
	t.Helper()
	site, _ := r.s.Sites.Lookup(feedSite)
	for i := range evs {
		evs[i].SiteID = site.ID
	}
	if err := r.s.DB.InsertEvents(t.Context(), evs); err != nil {
		t.Fatal(err)
	}
}

func diagEv(ua string, at time.Time, props string) store.Event {
	return store.Event{TS: at.UnixMilli(), Source: "server", Kind: "request", IP: diagAddr, IPKey: diagAddr, UA: ua,
		Method: "GET", Path: "/a", Status: 200, Props: props}
}

func diagGet(t *testing.T, r *rig, kv ...string) map[string]any {
	t.Helper()
	params := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		params[kv[i]] = kv[i+1]
	}
	code, body := r.get(t, "diag", params)
	if code != http.StatusOK {
		t.Fatalf("diag %v: %d %v", params, code, body)
	}
	return body
}

func block(t *testing.T, body map[string]any, name string) map[string]any {
	t.Helper()
	m, ok := body[name].(map[string]any)
	if !ok {
		t.Fatalf("no %s block: %v", name, body)
	}
	return m
}

func TestDiag_ClassifierState(t *testing.T) {
	r := diagRig(t)
	body := diagGet(t, r)
	c := block(t, body, "classifier")
	if len(body) != 1 || c["started"] != nil || c["last_ok"] != nil || c["remembered_day"] != nil || c["running"] != false {
		t.Errorf("before the first pass: %v", body)
	}

	r.addEvents(t, diagEv("curl/8", r.end, `{}`))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.s.Classifier.Pass(ctx); err == nil {
		t.Fatal("a pass on a cancelled context succeeded")
	}
	c = block(t, diagGet(t, r), "classifier")
	if c["error"] == "" || c["ended"] == nil || c["last_ok"] != nil || c["running"] != false || c["running_since"] != nil ||
		c["read_upto"] != 0.0 || c["newest_event_id"] != 1.0 {
		t.Errorf("after a failed pass: %v", c)
	}

	// A pass that hangs, on its second look at the clock.
	now, calls := r.s.now(), 0
	blocked, gate, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	release := sync.OnceFunc(func() { close(gate) })
	defer release()
	r.s.Classifier.Now = func() time.Time { // the pass's goroutine alone calls it
		if calls++; calls == 2 {
			close(blocked)
			<-gate
		}
		return now
	}
	go func() { done <- r.s.Classifier.Pass(t.Context()) }()
	waittest.Done(t, "the pass hangs", blocked)
	c = block(t, diagGet(t, r), "classifier")
	if c["running"] != true || c["running_since"] != iso(now) || c["read_upto"] != 0.0 {
		t.Errorf("during a pass: %v", c)
	}
	release()
	if err := waittest.Recv(t, "the pass ends", done); err != nil {
		t.Fatal(err)
	}
	c = block(t, diagGet(t, r), "classifier")
	if c["running"] != false || c["running_since"] != nil || c["error"] != "" || c["last_ok"] != iso(now) ||
		c["read_upto"] != 1.0 || c["remembered_day"] != "2026-11-22" {
		t.Errorf("after the pass: %v", c)
	}
}

func TestDiag_Address(t *testing.T) {
	r := diagRig(t)
	r.addEvents(t,
		diagEv("curl/8", r.end.Add(-day1), `{}`),
		diagEv(diagUA, r.end.Add(-2*time.Minute), `{"sf_mode":"navigate","lang":"de"}`),
		diagEv("curl/8", r.end.Add(-time.Minute), `{}`),
		diagEv("curl/8", r.end.Add(-time.Minute), `{}`))
	if err := r.s.Classifier.Pass(t.Context()); err != nil {
		t.Fatal(err)
	}
	// After the pass, dated before the others: not weighed yet, and still the newest id.
	late := diagEv(diagUA, r.end.Add(-time.Hour), `{"late":"<b>"}`)
	late.Visitor, late.SID, late.Account, late.Name = "v1", "s1", "a1", "document"
	r.addEvents(t, late)

	body := diagGet(t, r, "site", feedSite, "addr", diagAddr)
	if d := block(t, body, "day"); d["date"] != "2026-11-22" || d["from"] != "2026-11-22T00:00:00Z" ||
		d["to"] != "2026-11-23T00:00:00Z" {
		t.Errorf("day %v", d)
	}
	st := block(t, body, "stored")
	if rs, _ := st["reasons"].([]any); st["class"] != "unknown" || len(rs) == 0 || st["updated_at"] == nil {
		t.Errorf("stored %v", st)
	}
	rem := block(t, body, "remembered")
	if rem["class"] != "unknown" || rem["day"] != "2026-11-22" || rem["last_ok"] != iso(r.s.now()) || rem["applies"] != true {
		t.Errorf("remembered %v", rem)
	}
	cl := block(t, body, "clients")
	rows := listRows(cl)
	if cl["as_of"] != "now" || cl["newest_event_id"] != 5.0 || len(rows) != 2 {
		t.Fatalf("clients %v", cl)
	}
	for _, row := range rows {
		if row["ua"] != diagUA && row["ua"] != "curl/8" || row["n"] != 2.0 || row["server"] != 2.0 || row["webdriver"] != false {
			t.Errorf("client %v", row)
		}
	}
	evs, _ := body["events"].([]any)
	if len(evs) != 4 || body["next"] != "" {
		t.Fatalf("events %v, next %v", evs, body["next"])
	}
	e := evs[0].(map[string]any)
	if props, _ := e["props"].(map[string]any); e["id"] != 5.0 || e["cls"] != 0.0 || e["class"] != "unknown" ||
		e["ua"] != diagUA || e["path"] != "/a" || e["status"] != 200.0 || e["visitor"] != "v1" || e["sid"] != "s1" ||
		e["account"] != "a1" || e["name"] != "document" || e["t"] != iso(r.end.Add(-time.Hour)) || props["late"] != "<b>" {
		t.Errorf("newest event %v", e)
	}
	if e := evs[1].(map[string]any); e["id"] != 4.0 || e["cls"] != float64(store.ClsUnknown) {
		t.Errorf("a weighed event %v", e)
	}
	if c := block(t, body, "classifier"); c["read_upto"] != 4.0 || c["newest_event_id"] != 5.0 {
		t.Errorf("classifier %v", c)
	}

	// Yesterday: its own verdict, and what is remembered now does not explain it.
	body = diagGet(t, r, "site", feedSite, "addr", diagAddr, "day", "2026-11-21")
	rem = block(t, body, "remembered")
	if rem["applies"] != false || rem["day"] != "2026-11-22" || rem["last_ok"] == nil {
		t.Errorf("yesterday's remembered %v", rem)
	}
	if evs, _ := body["events"].([]any); len(evs) != 1 || block(t, body, "stored")["class"] != "unknown" ||
		block(t, body, "clients")["newest_event_id"] != 1.0 {
		t.Errorf("yesterday %v", body)
	}

	// An address never seen: empty, not absent.
	body = diagGet(t, r, "site", feedSite, "addr", "203.0.113.8")
	for _, k := range []string{"stored", "remembered"} {
		if v, ok := body[k]; !ok || v != nil {
			t.Errorf("%s of an unknown address: %v, %v", k, v, ok)
		}
	}
	noNullLists(t, "diag", body)
	if evs, ok := body["events"].([]any); !ok || len(evs) != 0 {
		t.Errorf("events of an unknown address: %v", body["events"])
	}

	// Without a classifier its parts are left out.
	r.s.Classifier = nil
	body = diagGet(t, r, "site", feedSite, "addr", diagAddr)
	for _, k := range []string{"classifier", "remembered", "clients"} {
		if _, ok := body[k]; ok {
			t.Errorf("%s without a classifier", k)
		}
	}
	if evs, _ := body["events"].([]any); len(evs) != 4 || block(t, body, "stored")["class"] != "unknown" {
		t.Errorf("without a classifier: %v", body)
	}
	if body := diagGet(t, r); len(body) != 0 {
		t.Errorf("without a classifier or an address: %v", body)
	}
}

// The figures the pass reads beside the day's own statement, and the site's facts.
func TestDiag_ClientFigures(t *testing.T) {
	r := diagRig(t)
	site, _ := r.s.Sites.Lookup(feedSite)
	if err := r.s.DB.AddStats(t.Context(), []store.IngestStat{{SiteID: site.ID, Hour: r.end.Unix() / 3600,
		Accepted: 5}}); err != nil {
		t.Fatal(err)
	}
	const other = diagUA + " Edg/159.0.0.0"
	browser := func(ip, kind, ua, props string) store.Event {
		return store.Event{TS: r.end.UnixMilli(), Source: "browser", Kind: kind, IP: ip, IPKey: ip, UA: ua,
			Visitor: "v1", Path: "/a", Props: props}
	}
	r.addEvents(t,
		diagEv(diagUA, r.end, `{"sf_mode":"navigate","lang":"de"}`),
		browser("203.0.113.8", "page_view", diagUA, `{}`),
		browser(diagAddr, "page_view", other,
			`{"ctx":{"gl":["Google","SwiftShader"]},"hdr":{"origin":"https://lens.example.com"}}`),
		browser(diagAddr, "engagement", other, `{"p":{"ms":4000,"inputs":{"pointer":1}}}`))

	cl := block(t, diagGet(t, r, "site", feedSite, "addr", diagAddr), "clients")
	if f := block(t, cl, "site"); len(f) != 4 || f["feed"] != true || f["script"] != true || f["fetch_meta"] != true ||
		f["assets"] != false {
		t.Errorf("site %v", f)
	}
	rows := listRows(cl)
	if len(rows) != 2 {
		t.Fatalf("clients %v", cl)
	}
	for _, row := range rows {
		ind, ok := row["indicators"].([]any)
		switch row["ua"] {
		case diagUA:
			if row["beacon_elsewhere"] != true || row["active"] != 0.0 || !ok || len(ind) != 0 {
				t.Errorf("the client with its beacon elsewhere: %v", row)
			}
		case other:
			if row["beacon_elsewhere"] != false || row["active"] != 1.0 || len(ind) != 1 || ind[0] != "software rendering" {
				t.Errorf("the client with indicators: %v", row)
			}
		default:
			t.Errorf("client %v", row)
		}
	}
}

func TestDiag_Paging(t *testing.T) {
	r := diagRig(t)
	const n = diagPage + 3
	evs := make([]store.Event, n)
	for i := range evs { // ids and times run against each other: the page goes by id
		evs[i] = diagEv("curl/8", r.end.Add(-time.Duration(i)*time.Second), `{}`)
	}
	r.addEvents(t, evs...)
	want := float64(n)
	check := func(body map[string]any, size int) {
		t.Helper()
		got, _ := body["events"].([]any)
		if len(got) != size {
			t.Fatalf("%d events, want %d", len(got), size)
		}
		for _, e := range got {
			if id := e.(map[string]any)["id"]; id != want {
				t.Fatalf("event %v, want %v", id, want)
			}
			want--
		}
	}
	first := diagGet(t, r, "site", feedSite, "addr", diagAddr)
	check(first, diagPage)
	next, _ := first["next"].(string)
	if next != "4" {
		t.Fatalf("next %q", next)
	}
	second := diagGet(t, r, "site", feedSite, "addr", diagAddr, "before", next)
	check(second, 3)
	if second["next"] != "" {
		t.Errorf("next after the last page: %v", second["next"])
	}
}

// Whatever a row holds, the answer encodes: a failure there comes after the 200.
func TestDiag_RawJSON(t *testing.T) {
	for in, want := range map[string]string{"": "null", `{"a":1}`: `{"a":1}`, `{"a`: `"{\"a"`} {
		got, err := json.Marshal(rawJSON(in))
		if err != nil || string(got) != want {
			t.Errorf("rawJSON(%q) = %s, %v, want %s", in, got, err, want)
		}
	}
}

func TestDiag_BadParameters(t *testing.T) {
	r := diagRig(t)
	for _, params := range []map[string]string{
		{"addr": diagAddr},
		{"site": feedSite},
		{"site": "unknown.example.com", "addr": diagAddr},
		{"site": feedSite, "addr": "not-an-address"},
		{"site": feedSite, "addr": "203.0.113.0/24"},
		{"site": feedSite, "addr": diagAddr, "day": "22.11.2026"},
		{"site": feedSite, "addr": diagAddr, "day": "2026-02-30"},
		{"site": feedSite, "addr": diagAddr, "before": "x"},
		{"site": feedSite, "addr": diagAddr, "before": "0"},
	} {
		if code, body := r.get(t, "diag", params); code != http.StatusBadRequest || body["detail"] == nil {
			t.Errorf("diag %v: %d %v, want 400 with detail", params, code, body)
		}
	}
}
