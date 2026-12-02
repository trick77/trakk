package abuse

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/ratelimit"

	"github.com/trick77/trakk/backend/internal/apix"
	"github.com/trick77/trakk/backend/internal/sites"
	"github.com/trick77/trakk/backend/internal/store"
)

// Refused fetches pass three throttles before their 401, narrow to wide, as the admin token's sign-in does
// (app/auth.go); an authorised fetch passes none, so callers without the key never hold it up. Per client
// (IPv4 address, IPv6 /64) fetchGap apart, per network (IPv4 /24, IPv6 /48) fetchNetGap apart, across all callers
// fetchAllGap apart. A guesser gets at most 4 keys a second in all; nftables-blacklist fetches a few times a day.
const (
	fetchGap     = time.Second
	fetchNetGap  = 500 * time.Millisecond
	fetchAllGap  = 250 * time.Millisecond
	fetchMaxWait = 5 * time.Second
	fetchAllWait = 15 * time.Second
)

// realm is the WWW-Authenticate challenge a refused fetch names.
const realm = `Basic realm="abusers"`

// Handler is GET /api/abusers: the live list as plain CIDRs, one per line, for nftables-blacklist. The body never
// holds a comment or any other text: nftables-blacklist greps every IP-shaped string out of it.
type Handler struct {
	Store       *store.Store
	Job         *Job     // Serve(ctx, now) per enforced fetch
	KeyHashes   []string // hex sha256 of each key, one per fetching host; none: the endpoint answers 404 (feature off)
	Enforce     bool     // false: shadow mode, an authorised fetch gets 200 with an empty body
	TrustedHops int
	Now         func() time.Time

	once                          sync.Once
	fetches, fetchesNet, fetchAll *ratelimit.Throttle
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// ServeHTTP answers a fetch: 404 with no key configured, the list with the key, else 429 past the throttles or 401.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if len(h.KeyHashes) == 0 {
		apix.Error(w, http.StatusNotFound, "not found")
		return
	}
	ctx := r.Context()
	hash, ok := h.authorised(r)
	if !ok {
		// Only a refused fetch waits its turn: guessing stays slow, and callers without the key never starve the
		// real fetch's.
		if err := h.turn(r); err != nil {
			if t, ok := errors.AsType[*ratelimit.ThrottledError](err); ok {
				apix.TooMany(w, t.RetryAfter)
				return
			}
			apix.Error(w, http.StatusServiceUnavailable, "fetch not checked") // the client left while queued
			return
		}
		slog.WarnContext(ctx, "Abusers fetch refused", "ip", apix.ClientIP(h.TrustedHops)(r))
		w.Header().Set("WWW-Authenticate", realm)
		apix.Error(w, http.StatusUnauthorized, "wrong key")
		return
	}
	now := h.now()
	if addr, ok := apix.ClientAddr(r, h.TrustedHops); ok {
		if err := h.Store.NoteAbuserFetch(ctx, addr.String(), KeyID(hash), now); err != nil {
			apix.ServerError(w, r, err)
			return
		}
	}
	var lines []string
	if h.Enforce {
		var err error
		if lines, err = h.Job.Serve(ctx, now); err != nil {
			apix.ServerError(w, r, err)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if len(lines) > 0 {
		_, _ = w.Write([]byte(strings.Join(lines, "\n") + "\n"))
	}
}

// authorised returns the configured hash of the key r carries: as Basic auth's password (any user), else as a bearer
// token. The hashes are compared in constant time, every one of them: which key matched shows in no timing.
func (h *Handler) authorised(r *http.Request) (string, bool) {
	key, ok := "", false
	if _, pw, basic := r.BasicAuth(); basic {
		key, ok = pw, true
	} else {
		key, ok = httpx.Bearer(r)
	}
	if !ok || key == "" {
		return "", false
	}
	got := []byte(sites.HashKey(key))
	match, found := 0, 0
	for i, want := range h.KeyHashes {
		eq := subtle.ConstantTimeCompare(got, []byte(strings.ToLower(want)))
		match = subtle.ConstantTimeSelect(eq, i, match)
		found |= eq
	}
	if found != 1 {
		return "", false
	}
	return strings.ToLower(h.KeyHashes[match]), true
}

// KeyID names a key in the fetch log and on the dashboard: its hash's first 8 hex characters, never the key or the
// whole hash.
func KeyID(hash string) string {
	if len(hash) > 8 {
		return hash[:8]
	}
	return hash
}

// turn waits r's turn in the throttles, narrow to wide: a caller refused by its own queue never takes a place in the
// shared one. Keys are always an address or a prefix (apix.ClientKey), never a header's text.
func (h *Handler) turn(r *http.Request) error {
	h.once.Do(func() {
		if h.fetches == nil {
			h.fetches = ratelimit.NewThrottle(fetchGap, fetchMaxWait)
		}
		if h.fetchesNet == nil {
			h.fetchesNet = ratelimit.NewThrottle(fetchNetGap, fetchMaxWait)
		}
		if h.fetchAll == nil {
			h.fetchAll = ratelimit.NewThrottle(fetchAllGap, fetchAllWait)
		}
	})
	for _, q := range []struct {
		t   *ratelimit.Throttle
		key string
	}{
		{h.fetches, apix.ClientKey(h.TrustedHops, 32, 64)(r)},
		{h.fetchesNet, apix.ClientKey(h.TrustedHops, 24, 48)(r)},
		{h.fetchAll, ""},
	} {
		if err := q.t.Wait(r.Context(), q.key); err != nil {
			return err
		}
	}
	return nil
}
