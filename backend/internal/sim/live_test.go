package sim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/trakk/backend/internal/ingest"
	"github.com/trick77/trakk/backend/internal/sites"
	"github.com/trick77/trakk/backend/internal/store"
)

func TestKnobs(t *testing.T) {
	var warned []string
	warn := func(s string) { warned = append(warned, s) }
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if k := ReadKnobs(env(nil), warn); k != DefaultKnobs() || len(warned) != 0 {
		t.Errorf("defaults %+v, warned %v", k, warned)
	}
	k := ReadKnobs(env(map[string]string{"BACKEND_SIM_SEED": "42", "BACKEND_SIM_SCALE": "2.5", "BACKEND_SIM_SPEED": "60",
		"BACKEND_SIM_PORT": "9091", "BACKEND_SIM_DAYS": "7", "BACKEND_SIM_SCENARIOS": "hammer, nope", "BACKEND_SIM_START": "2026-11-22T13:30:00Z",
		"BACKEND_SIM_CLASSIFY": "false", "BACKEND_SIM_FEED_OUTAGE": "15", "BACKEND_SIM_FLOOD": "48", "BACKEND_SIM_LATE_FEED": "never",
		"BACKEND_SIM_SLOW_MS": "800", "BACKEND_SIM_EMPTY_SITE": "1"}), warn)
	if k.Seed != 42 || k.Scale != 2.5 || k.Speed != 60 || k.Port != 9091 || k.Days != 7 || k.Scenarios != "hammer" ||
		!k.Start.Equal(anchor) || k.Classify || k.FeedOutage != 15*time.Minute || k.Flood != "48" || k.LateFeed != LateFeedNever ||
		k.SlowMS != 800 || !k.EmptySite || len(warned) != 1 || !strings.Contains(warned[0], "nope") {
		t.Errorf("set %+v, warned %v", k, warned)
	}
	warned = nil
	k = ReadKnobs(env(map[string]string{"BACKEND_SIM_SEED": "x", "BACKEND_SIM_SCALE": "-1", "BACKEND_SIM_SPEED": "NaN",
		"BACKEND_SIM_PORT": "70000", "BACKEND_SIM_DAYS": "1.5", "BACKEND_SIM_START": "yesterday", "BACKEND_SIM_CLASSIFY": "maybe",
		"BACKEND_SIM_FLOOD": "huge", "BACKEND_SIM_LATE_FEED": "soon"}), warn)
	if d := DefaultKnobs(); k.Seed != d.Seed || k.Scale != d.Scale || k.Speed != d.Speed || k.Port != d.Port ||
		k.Days != d.Days || !k.Start.IsZero() || !k.Classify || k.Flood != "" || k.LateFeed != LateFeedOff || len(warned) != 9 {
		t.Errorf("bad values %+v, warned %d: %v", k, len(warned), warned)
	}
	// The variables' ranges are the flags' too: Validate refuses what ReadKnobs would have ignored.
	if err := DefaultKnobs().Validate(); err != nil {
		t.Errorf("defaults invalid: %v", err)
	}
	for _, f := range []func(*Knobs){
		func(k *Knobs) { k.Scale = math.NaN() }, func(k *Knobs) { k.Scale = math.Inf(1) }, func(k *Knobs) { k.Scale = 0 },
		func(k *Knobs) { k.Scale = 1e9 }, func(k *Knobs) { k.Speed = 0 }, func(k *Knobs) { k.Speed = math.NaN() },
		func(k *Knobs) { k.Speed = math.Inf(1) }, func(k *Knobs) { k.Speed = -1 }, func(k *Knobs) { k.Days = -1 },
		func(k *Knobs) { k.Days = 100_000 }, func(k *Knobs) { k.Port = 0 }, func(k *Knobs) { k.SlowMS = -1 },
		func(k *Knobs) { k.FeedOutage = -time.Minute }, func(k *Knobs) { k.Flood = "huge" },
		func(k *Knobs) { k.Scenarios = "nope" },
	} {
		k := DefaultKnobs()
		f(&k)
		if k.Validate() == nil {
			t.Errorf("accepted %+v", k)
		}
	}
	// Nothing out of range reaches a world or a live run.
	if _, err := NewWorld(Options{Scale: math.NaN(), Ref: &Reference{}}); err == nil {
		t.Error("a NaN scale made a world")
	}
	if r := newRng(1); r.poisson(math.NaN()) != 0 || r.poisson(math.Inf(1)) != 0 {
		t.Error("poisson of no number")
	}
	// The awkward behaviours become live windows; an empty site joins the default ones.
	k = ReadKnobs(env(map[string]string{"BACKEND_SIM_FEED_OUTAGE": "15", "BACKEND_SIM_FLOOD": "addr", "BACKEND_SIM_LATE_FEED": "5",
		"BACKEND_SIM_EMPTY_SITE": "true"}), warn)
	ref, err := OpenReference(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w, err := k.World(ref, anchor)
	if err != nil {
		t.Fatal(err)
	}
	lens, _ := w.Site("lens.example.com")
	blog, _ := w.Site("blog.example.org")
	if w.FeedDelivers(lens, anchor.Add(5*time.Minute)) || !w.FeedDelivers(lens, anchor.Add(20*time.Minute)) ||
		w.FeedDelivers(blog, anchor.Add(time.Minute)) || !w.FeedDelivers(blog, anchor.Add(6*time.Minute)) ||
		!w.in("flood-addr", anchor.Add(2*time.Minute)) || len(w.Sites) != 5 {
		t.Errorf("live windows wrong: %+v", w.Scenarios)
	}
	// A late feed of 0 minutes starts at the start, not never; "never" never.
	for raw, delivers := range map[string]bool{"0": true, "never": false} {
		k = ReadKnobs(env(map[string]string{"BACKEND_SIM_LATE_FEED": raw}), warn)
		if w, err = k.World(ref, anchor); err != nil {
			t.Fatal(err)
		}
		blog, _ = w.Site("blog.example.org")
		if w.FeedDelivers(blog, anchor.Add(-time.Minute)) || w.FeedDelivers(blog, anchor.Add(time.Minute)) != delivers ||
			k.Validate() != nil {
			t.Errorf("BACKEND_SIM_LATE_FEED=%s: %v, delivering after the start %v", raw, k.LateFeed, !delivers)
		}
	}
}

// A rate means what it says: the scale it sets sends that many events a second of wall time over the live week, the
// actors that do not scale included; one out of reach says so.
func TestScaleFor(t *testing.T) {
	ref, err := OpenReference(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ rate, speed float64 }{{0.05, 1}, {2, 60}, {50, 1200}, {1, 60}}
	if !raceOn {
		cases = append(cases, struct{ rate, speed float64 }{20, 60})
	}
	for _, c := range cases {
		k := DefaultKnobs()
		k.Speed = c.speed
		s, err := k.ScaleFor(ref, anchor, c.rate)
		if err != nil {
			t.Fatalf("rate %v at speed %v: %v", c.rate, c.speed, err)
		}
		k.Scale = s
		w, err := k.World(ref, anchor)
		if err != nil {
			t.Fatal(err)
		}
		got := float64(w.LiveEvents()) / (liveWeek.Seconds() / c.speed)
		if math.Abs(got-c.rate) > 0.1*c.rate {
			t.Errorf("rate %v at speed %v: scale %.3g sends %.3g events a second", c.rate, c.speed, s, got)
		}
	}
	k := DefaultKnobs()
	k.Speed = 3600
	if _, err := k.ScaleFor(ref, anchor, 0.01); err == nil || !strings.Contains(err.Error(), "fixed actors") {
		t.Errorf("a rate below the fixed actors': %v", err)
	}
	k.Speed = 1
	if _, err := k.ScaleFor(ref, anchor, 100); err == nil || !strings.Contains(err.Error(), "-speed") {
		t.Errorf("a rate beyond the largest scale: %v", err)
	}
}

func TestLiveTick(t *testing.T) {
	w := testWorld(t, 1, "baseline")
	start := time.Now()
	l := NewLive(w, start, 60)
	if got := l.Tick(start); len(got) != 0 {
		t.Errorf("at the start: %d requests", len(got))
	}
	// A minute of wall time is an hour of the world's, handed out once.
	a := l.Tick(start.Add(30 * time.Second))
	b := l.Tick(start.Add(time.Minute))
	all := w.Requests(anchor, anchor.Add(time.Hour))
	if len(a)+len(b) != len(all) || len(a) == 0 || len(b) == 0 {
		t.Errorf("%d + %d requests, the hour has %d", len(a), len(b), len(all))
	}
	if !l.WorldTime(start.Add(time.Minute)).Equal(anchor.Add(time.Hour)) ||
		l.Clock()(anchor.Add(time.Hour)) != start.Add(time.Minute).UnixMilli() {
		t.Error("world time and wall time do not map")
	}
	// After an idle spell the world skips ahead: only the last MaxGap's traffic, at most MaxSpan of it.
	c := l.Tick(start.Add(time.Hour))
	if want := w.Requests(l.WorldTime(start.Add(time.Hour)).Add(-time.Hour), l.WorldTime(start.Add(time.Hour))); len(c) != len(want) {
		t.Errorf("after idling %d requests, want the gap's %d", len(c), len(want))
	}
	// A refused request comes again after its wait; a hammer's never.
	q := c[0]
	if !l.Retry(q, time.Second) || len(l.Tick(start.Add(time.Hour+2*time.Second))) == 0 {
		t.Error("retry not due")
	}
	if l.Retry(&Request{batch: &batch{hammer: true}}, time.Second) {
		t.Error("a hammer retried")
	}
	for _, s := range []float64{0, -1, math.NaN(), math.Inf(1), 1e12} {
		if NewLive(w, start, s).Speed != 1 {
			t.Errorf("speed %v not defaulted", s)
		}
	}
}

// At the largest speed one tick stays bounded: an hour of world time after any idle spell, a delivery cut at its
// time budget, and world time never overflowing however long the run.
func TestLiveBounded(t *testing.T) {
	w := testWorld(t, 2, "baseline")
	start := time.Now()
	l := NewLive(w, start, SpeedLimit.Max())
	l.Tick(start.Add(time.Second))
	reqs := l.Tick(start.Add(10 * time.Minute)) // ten idle minutes: 10 days of the world
	to := l.WorldTime(start.Add(10 * time.Minute))
	if len(reqs) == 0 {
		t.Fatal("nothing after the idle spell")
	}
	for _, q := range reqs {
		if q.At.Before(to.Add(-l.MaxSpan)) || q.At.After(to) {
			t.Fatalf("a request at %v, the tick spans %v to %v", q.At, to.Add(-l.MaxSpan), to)
		}
	}
	if len(w.plans) > maxPlans {
		t.Errorf("%d day plans held", len(w.plans))
	}
	// A tick holds at most MaxEvents: a live flood's ten minutes are thousands, the earlier ones skipped.
	k := DefaultKnobs()
	k.Flood, k.Scale = "addr", 0.5
	fw, err := k.World(w.Ref, anchor)
	if err != nil {
		t.Fatal(err)
	}
	fl := NewLive(fw, start, 60)
	fl.MaxEvents = 1000
	events := 0
	flooded := fl.Tick(start.Add(11 * time.Second)) // eleven minutes of the world: the flood
	for _, q := range flooded {
		events += q.Events()
	}
	if events > fl.MaxEvents || fl.Skipped == 0 || len(flooded) == 0 {
		t.Errorf("a flood's tick: %d events in %d requests, %d skipped", events, len(flooded), fl.Skipped)
	}
	// A delivery stops at its budget and counts what it left: at 2 ms a request or more, 20 ms start 11 at most.
	slow := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Millisecond)
		rw.WriteHeader(http.StatusNoContent)
	})
	l.Budget = 20 * time.Millisecond
	s := l.Deliver(t.Context(), Handlers{Browser: slow, Feed: slow}, reqs)
	if s.Requests > 11 || s.Skipped == 0 || s.Requests+s.Skipped != len(reqs) {
		t.Errorf("delivery of %d: %v, %d skipped", len(reqs), s, s.Skipped)
	}
	// A month of wall time at the largest speed is beyond a time.Duration; world time still only moves forward.
	prev := l.WorldTime(start)
	for d := range 400 {
		at := l.WorldTime(start.Add(time.Duration(d) * day))
		if at.Before(prev) || at.Sub(w.Anchor) > maxWorld {
			t.Fatalf("day %d of wall time: world time %v after %v", d, at, prev)
		}
		prev = at
	}
	if l.Clock()(prev) < start.UnixMilli() {
		t.Error("the clock maps the far world time before the start")
	}
}

// collector is an in-process collector on the real clock, its writer running.
func collector(t *testing.T, w *World) (*store.Store, *ingest.Collector) {
	t.Helper()
	st := testStore(t, w)
	rows, err := st.Sites(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reg, err := sites.New(rows)
	if err != nil {
		t.Fatal(err)
	}
	counters := ingest.NewCounters(nil)
	c := &ingest.Collector{Sites: reg, Counters: counters, Writer: ingest.NewWriter(st, counters, 0, nil, quietLog()),
		Browser: ingest.BrowserTiers(1, nil), Feed: ingest.FeedLimiter(nil), TrustedHops: 1}
	ctx, cancel := context.WithCancel(context.Background())
	go c.Writer.Run(ctx)
	t.Cleanup(func() { cancel(); <-c.Writer.Done() })
	return st, c
}

// Live traffic over HTTP: accepted, the hammer refused and never retried, everyone else within the limits.
func TestSend(t *testing.T) {
	w := testWorld(t, 1, "hammer")
	w.Scenarios[1].From, w.Scenarios[1].To = 0, 10*time.Minute
	st, c := collector(t, w)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/in", c.HandleBrowser)
	mux.HandleFunc("POST /api/feed", c.HandleFeed)
	var refused atomic.Int64 // 429s answered
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		mux.ServeHTTP(sw, r)
		if sw.status == http.StatusTooManyRequests {
			refused.Add(1)
		}
	}))
	defer srv.Close()
	// The run ends once the hammer's window has passed, a 429 was answered and both kinds are written, not after a
	// fixed wall-clock span: under the gate's load (every package at once, -race) a second and a half once passed
	// with no person's event sent.
	var hammer, people int
	var countErr error
	counts := func() {
		countErr = errors.Join(
			st.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE ip = ?`, HammerAddr.String()).Scan(&hammer),
			st.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE source = 'browser' AND ip != ?`,
				HammerAddr.String()).Scan(&people))
	}
	l := NewLive(w, time.Now(), 1200) // 20 minutes of the world a second
	hammerEnd := w.Anchor.Add(w.Scenarios[1].To)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			counts()
			if countErr == nil && hammer > 0 && people > 0 && refused.Load() > 0 &&
				l.WorldTime(time.Now()).After(hammerEnd) {
				cancel()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	s, err := Send(ctx, l, SendOptions{Target: srv.URL, For: 30 * time.Second, Every: 50 * time.Millisecond})
	cancel()
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if s.Events == 0 || s.Refused[http.StatusTooManyRequests] == 0 || len(s.Refused) != 1 {
		t.Errorf("stats %v", s)
	}
	time.Sleep(400 * time.Millisecond) // the writer's beat: what was in flight at the end
	if counts(); countErr != nil {
		t.Fatal(countErr)
	}
	if hammer == 0 || people == 0 || hammer > 20*80 {
		t.Errorf("hammer events %d, people's %d", hammer, people)
	}
	if _, err := Send(t.Context(), l, SendOptions{Target: "ftp://x"}); err == nil {
		t.Error("a non-HTTP target accepted")
	}
	if _, err := Send(t.Context(), l, SendOptions{Target: "http://127.0.0.1:1", For: time.Second}); err == nil {
		t.Error("an unreachable target is no error")
	}
}

// A 429 is honoured: the refused batch comes again, whole, no earlier than its Retry-After.
func TestSendBacksOff(t *testing.T) {
	w := testWorld(t, 1, "baseline")
	var mu sync.Mutex
	refused := map[string]time.Time{} // the first event of each refused batch → when
	var retried []time.Duration
	// The run ends on the third batch back, a while later: time for one that comes back twice to show.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var b struct {
			Events []json.RawMessage `json:"events"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &b)
		key := r.URL.Path + string(b.Events[0])
		mu.Lock()
		defer mu.Unlock()
		if at, ok := refused[key]; ok {
			if retried = append(retried, time.Since(at)); len(retried) == 3 {
				time.AfterFunc(1200*time.Millisecond, cancel)
			}
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		if len(refused) < 3 {
			refused[key] = time.Now()
			rw.Header().Set("Retry-After", "1")
			rw.WriteHeader(http.StatusTooManyRequests)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	s, err := Send(ctx, NewLive(w, time.Now(), 3600), SendOptions{Target: srv.URL, For: waittest.HangGuard,
		Every: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if s.Retried != 3 || s.Refused[http.StatusTooManyRequests] != 3 || len(retried) != 3 {
		t.Fatalf("stats %v, retried %v", s, retried)
	}
	for _, d := range retried {
		if d < time.Second {
			t.Errorf("sent again after %v, Retry-After said 1 s", d)
		}
	}
}

// A request without an answer or with a 5xx comes again after a back-off, as a real client's would.
func TestSendRetriesFailures(t *testing.T) {
	w := testWorld(t, 1, "baseline")
	var mu sync.Mutex
	failed := map[string]bool{} // the first event of each failed batch
	var back, delivered int
	// The run ends on the fifth batch back, a while later: time for one that comes back twice to show.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var b struct {
			Events []json.RawMessage `json:"events"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &b)
		key := r.URL.Path + string(b.Events[0])
		mu.Lock()
		defer mu.Unlock()
		switch {
		case failed[key]:
			if back++; back == 5 {
				time.AfterFunc(500*time.Millisecond, cancel)
			}
		case len(failed) < 3:
			failed[key] = true
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		case len(failed) < 5:
			failed[key] = true
			conn, _, _ := rw.(http.Hijacker).Hijack()
			_ = conn.Close() // no answer at all
			return
		}
		delivered++
		rw.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	s, err := Send(ctx, NewLive(w, time.Now(), 3600), SendOptions{Target: srv.URL, For: waittest.HangGuard,
		Every: 20 * time.Millisecond, Backoff: func(int) time.Duration { return 50 * time.Millisecond }})
	mu.Lock()
	defer mu.Unlock()
	if err != nil || s.Failed != 5 || s.Retried != 5 || back != 5 || delivered == 0 {
		t.Errorf("stats %v, %v; %d failed batches back", s, err, back)
	}
}

// A target failing everything is given up after a while; one refusing a site's batches for good (a wrong key, an
// unknown site) at once, with what it means.
func TestSendGivesUp(t *testing.T) {
	w := testWorld(t, 1, "baseline")
	down := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()
	// Without For only the context ends a run that does not stop by itself, whatever error it then returns.
	ctx := waittest.Context(t)
	_, err := Send(ctx, NewLive(w, time.Now(), 3600), SendOptions{Target: down.URL,
		Every: 20 * time.Millisecond, GiveUp: 300 * time.Millisecond, Backoff: func(int) time.Duration { return 10 * time.Millisecond }})
	if err == nil || !strings.Contains(err.Error(), "giving up") || ctx.Err() != nil {
		t.Errorf("a target answering 502: %v, context %v", err, ctx.Err())
	}
	wrongKey := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/feed" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	}))
	defer wrongKey.Close()
	ctx = waittest.Context(t)
	_, err = Send(ctx, NewLive(w, time.Now(), 3600), SendOptions{Target: wrongKey.URL, Every: 20 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "/api/feed") || !strings.Contains(err.Error(), "feed key is wrong") ||
		ctx.Err() != nil {
		t.Errorf("a wrong key: %v, context %v", err, ctx.Err())
	}
}

// Live traffic into the server's own collector as the dashboard is asked, the answers slowed.
func TestWrap(t *testing.T) {
	w := testWorld(t, 1, "baseline")
	st, c := collector(t, w)
	l := NewLive(w, time.Now().Add(-time.Second), 3600)
	dash := l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }),
		Handlers{Browser: http.HandlerFunc(c.HandleBrowser), Feed: http.HandlerFunc(c.HandleFeed)}, 10*time.Millisecond)
	rec := httptest.NewRecorder()
	start := time.Now()
	dash.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/dash/overview", nil))
	if rec.Code != 204 || time.Since(start) < 10*time.Millisecond {
		t.Errorf("answer %d after %v", rec.Code, time.Since(start))
	}
	var n int
	var err error
	waittest.For(t, "events stored after a dashboard request", func() bool {
		err = st.DB.QueryRow(`SELECT COUNT(*) FROM event`).Scan(&n)
		return err != nil || n > 0
	})
	if err != nil {
		t.Error(err)
	}
}

// statusWriter keeps the status a handler answered.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
