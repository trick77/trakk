package apix

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/trick77/ship/kit/ratelimit"
)

// MatchKeyHash returns the entry of hashes (hex sha256, lower-cased) that key hashes to; false without one, or
// without a key. Every hash is compared, in constant time: which key matched shows in no timing.
func MatchKeyHash(hashes []string, key string) (hash string, ok bool) {
	if key == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(key))
	got := []byte(hex.EncodeToString(sum[:]))
	match, found := 0, 0
	for i, want := range hashes {
		eq := subtle.ConstantTimeCompare(got, []byte(strings.ToLower(want)))
		match = subtle.ConstantTimeSelect(eq, i, match)
		found |= eq
	}
	if found != 1 {
		return "", false
	}
	return strings.ToLower(hashes[match]), true
}

// Turns are the three throttles a refused key passes before its 401: per client (IPv4 address, IPv6 /64), per
// network (IPv4 /24, IPv6 /48) and across all callers. One per endpoint: guessing at one never delays another's
// callers.
type Turns struct {
	TrustedHops      int
	Client, Net, All *ratelimit.Throttle
}

// NewTurns spaces a client's refusals gap apart, a network's netGap, everyone's allGap; the first two queue up to
// maxWait, the shared one up to allWait.
func NewTurns(trustedHops int, gap, netGap, allGap, maxWait, allWait time.Duration) *Turns {
	return &Turns{TrustedHops: trustedHops, Client: ratelimit.NewThrottle(gap, maxWait),
		Net: ratelimit.NewThrottle(netGap, maxWait), All: ratelimit.NewThrottle(allGap, allWait)}
}

// Wait waits r's turn, narrow to wide: a caller refused by its own queue never takes a place in the shared one. A
// *ratelimit.ThrottledError past a queue, else the context's error. Keys are always an address or a prefix
// (ClientKey), never a header's text.
func (t *Turns) Wait(r *http.Request) error {
	for _, q := range []struct {
		t   *ratelimit.Throttle
		key string
	}{
		{t.Client, ClientKey(t.TrustedHops, 32, 64)(r)},
		{t.Net, ClientKey(t.TrustedHops, 24, 48)(r)},
		{t.All, ""},
	} {
		if err := q.t.Wait(r.Context(), q.key); err != nil {
			return err
		}
	}
	return nil
}
