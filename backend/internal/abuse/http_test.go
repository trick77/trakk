package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/ratelimit"

	"github.com/trick77/trakk/backend/internal/sites"
	"github.com/trick77/trakk/backend/internal/store"
)

// testKey and otherKey are two fetching hosts' keys; fetchHandler takes both.
const (
	testKey  = "0123456789abcdef"
	otherKey = "fedcba9876543210"
)

var fetchNow = time.Date(2026, 11, 22, 13, 30, 0, 0, time.UTC)

// fetchHandler is a Handler on a fresh store with throttles that never hold a test up: the own address known (in a
// documentation range, public under AllowDocs), 203.0.113.128/25 never listed.
func fetchHandler(t *testing.T) *Handler {
	t.Helper()
	st := openStore(t)
	if err := st.PutSelfAddrs(t.Context(), []store.SelfAddr{{Addr: "198.51.100.9", Source: "iface",
		SeenAt: fetchNow}}); err != nil {
		t.Fatal(err)
	}
	job := &Job{Store: st, AllowDocs: true, Manual: []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")}}
	return &Handler{Store: st, Job: job, KeyHashes: []string{sites.HashKey(otherKey), sites.HashKey(testKey)}, Enforce: true,
		Now:        func() time.Time { return fetchNow },
		fetches:    ratelimit.NewThrottle(time.Nanosecond, time.Second),
		fetchesNet: ratelimit.NewThrottle(time.Nanosecond, time.Second),
		fetchAll:   ratelimit.NewThrottle(time.Nanosecond, time.Second)}
}

// listed writes live, unserved rows for the prefixes.
func listed(t *testing.T, st *store.Store, prefixes ...string) {
	t.Helper()
	var rows []store.Abuser
	for _, p := range prefixes {
		rows = append(rows, store.Abuser{Prefix: p, ASN: 64500, Rule: "scraper", Evidence: "{}", Strikes: 1,
			DecidedAt: fetchNow.Add(-time.Hour)})
	}
	if err := st.WriteAbusers(t.Context(), rows, nil); err != nil {
		t.Fatal(err)
	}
}

type fetchAuth func(r *http.Request)

func basic(user, key string) fetchAuth { return func(r *http.Request) { r.SetBasicAuth(user, key) } }

func bearer(key string) fetchAuth {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key) }
}

func fetch(h http.Handler, auth fetchAuth) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/api/abusers", nil)
	if auth != nil {
		auth(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// No key configured: the route is off (404). Otherwise a wrong key is refused with 401 and never recorded.
func TestAbusersHandlerRefuses(t *testing.T) {
	off := fetchHandler(t)
	off.KeyHashes = nil
	if w := fetch(off, basic("x", testKey)); w.Code != http.StatusNotFound {
		t.Errorf("no keys: status %d, want 404", w.Code)
	}

	h := fetchHandler(t)
	listed(t, h.Store, "203.0.113.5/32")
	for name, auth := range map[string]fetchAuth{
		"none": nil, "wrong basic": basic("x", "nope"), "wrong bearer": bearer("nope"), "empty basic": basic("x", ""),
		"hash as key": bearer(sites.HashKey(testKey)),
	} {
		w := fetch(h, auth)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != `Basic realm="abusers"` {
			t.Errorf("%s: WWW-Authenticate %q", name, got)
		}
	}
	fetches, err := h.Store.AbuserFetches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(fetches) != 0 {
		t.Errorf("refused fetches recorded: %+v", fetches)
	}
}

// Listed rows come back in order (IPv4 first), a never-blocked one left out, with the headers nftables-blacklist
// reads; the first fetch starts their clocks, a second keeps them; every fetch is recorded.
func TestAbusersHandlerServes(t *testing.T) {
	ctx := t.Context()
	h := fetchHandler(t)
	listed(t, h.Store, "2001:db8:5::/64", "203.0.113.5/32", "203.0.113.200/32")
	for name, auth := range map[string]fetchAuth{"basic": basic("x", testKey), "bearer": bearer(testKey),
		"basic, any user": basic("", testKey)} {
		w := fetch(h, auth)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", name, w.Code, w.Body)
		}
		if got, want := w.Body.String(), "203.0.113.5/32\n2001:db8:5::/64\n"; got != want {
			t.Errorf("%s: body %q, want %q", name, got, want)
		}
		if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Errorf("%s: Content-Type %q", name, got)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, got)
		}
		h.Now = func() time.Time { return fetchNow.Add(time.Hour) } // later fetches keep the first's clocks
	}
	rows, err := h.Store.Abusers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rows {
		switch a.Prefix {
		case "203.0.113.200/32":
			if !a.ServedAt.IsZero() {
				t.Errorf("never-blocked row served: %+v", a)
			}
		default:
			p := netip.MustParsePrefix(a.Prefix)
			if !a.ServedAt.Equal(fetchNow) || !a.UntilAt.Equal(fetchNow.Add(TTL(p, a.Strikes))) {
				t.Errorf("%s: served %v until %v", a.Prefix, a.ServedAt, a.UntilAt)
			}
		}
	}
	fetches, err := h.Store.AbuserFetches(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetches) != 1 || fetches[0].Addr != "192.0.2.1" || fetches[0].Fetches != 3 ||
		fetches[0].KeyID != sites.HashKey(testKey)[:8] {
		t.Errorf("fetches %+v", fetches)
	}
}

// Every configured key fetches; the log names the latest one by its hash's first 8 hex characters, never more. A
// key dropped from the list is refused from then on, the others keep fetching.
func TestAbusersHandlerKeys(t *testing.T) {
	ctx := t.Context()
	h := fetchHandler(t)
	for _, key := range []string{testKey, otherKey} {
		if w := fetch(h, basic("trakk", key)); w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", key, w.Code)
		}
		fetches, err := h.Store.AbuserFetches(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := sites.HashKey(key)[:8]; len(fetches) != 1 || fetches[0].KeyID != want {
			t.Errorf("after %s: fetches %+v, want key id %s", key, fetches, want)
		}
	}
	h.KeyHashes = []string{sites.HashKey(testKey)}
	if w := fetch(h, basic("trakk", otherKey)); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked key: status %d", w.Code)
	}
	if w := fetch(h, basic("trakk", testKey)); w.Code != http.StatusOK {
		t.Errorf("kept key: status %d", w.Code)
	}
}

// A fetcher's own address is left out from its first fetch on, not from the next daily refresh.
func TestAbusersHandlerSparesFetcher(t *testing.T) {
	h := fetchHandler(t)
	listed(t, h.Store, "192.0.2.1/32", "203.0.113.5/32") // httptest's client is 192.0.2.1
	w := fetch(h, basic("x", testKey))
	if got, want := w.Body.String(), "203.0.113.5/32\n"; w.Code != http.StatusOK || got != want {
		t.Errorf("status %d, body %q, want %q", w.Code, got, want)
	}
}

// Shadow mode and an unknown own address both answer an empty list, and start no clock.
func TestAbusersHandlerEmpty(t *testing.T) {
	for name, set := range map[string]func(h *Handler){
		"shadow": func(h *Handler) { h.Enforce = false },
		// The never-list read from a store with no own address in it.
		"no self": func(h *Handler) { h.Job = &Job{Store: openStore(t), AllowDocs: true} },
	} {
		t.Run(name, func(t *testing.T) {
			h := fetchHandler(t)
			listed(t, h.Store, "203.0.113.5/32")
			set(h)
			w := fetch(h, basic("x", testKey))
			if w.Code != http.StatusOK || w.Body.Len() != 0 {
				t.Fatalf("status %d, body %q", w.Code, w.Body)
			}
			if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Errorf("Content-Type %q", got)
			}
			rows, err := h.Store.Abusers(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || !rows[0].ServedAt.IsZero() {
				t.Errorf("rows %+v", rows)
			}
			fetches, err := h.Store.AbuserFetches(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(fetches) != 1 {
				t.Errorf("fetch not recorded: %+v", fetches)
			}
		})
	}
}

// A refused caller past its throttle gets 429 with Retry-After; the key's holder is never throttled, not even behind
// a flood of wrong keys from its own address.
func TestAbusersHandlerThrottles(t *testing.T) {
	h := fetchHandler(t)
	h.fetches = ratelimit.NewThrottle(time.Hour, 0)
	h.fetchAll = ratelimit.NewThrottle(time.Hour, 0)
	if w := fetch(h, basic("x", "nope")); w.Code != http.StatusUnauthorized {
		t.Fatalf("first wrong key: status %d", w.Code)
	}
	w := fetch(h, basic("x", "nope"))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Errorf("second wrong key: status %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	for i := range 3 {
		if w := fetch(h, basic("x", testKey)); w.Code != http.StatusOK {
			t.Errorf("key holder %d: status %d", i, w.Code)
		}
	}
}

// A refused caller that left before its turn is logged as 499: no fault, no line at error.
func TestAbusersHandlerClientGone(t *testing.T) {
	h := fetchHandler(t)
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/abusers", nil)
	basic("x", "nope")(r)
	w := httptest.NewRecorder()
	httpx.AccessLog(slog.Default(), httpx.AccessLogOptions{RoutineLevel: slog.LevelInfo})(h).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "{\"detail\":\"fetch not checked\"}\n" {
		t.Errorf("sent %d %q", w.Code, w.Body)
	}
	// The access line is the only one.
	var l map[string]any
	if err := json.Unmarshal(logs.Bytes(), &l); err != nil {
		t.Fatalf("log %q: %v", logs.String(), err)
	}
	if l["msg"] != "http_request" || l["level"] != "INFO" || l["cancelled"] != true ||
		l["status"] != float64(httpx.StatusClientClosedRequest) {
		t.Errorf("access line %v, want 499 at INFO, cancelled", l)
	}
}
