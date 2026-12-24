package apix

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/ratelimit"
)

func keyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func TestMatchKeyHash(t *testing.T) {
	a, b, c := keyHash("key-a"), keyHash("key-b"), keyHash("key-c")
	for _, tt := range []struct {
		name   string
		hashes []string
		key    string
		want   string
	}{
		{"first of several", []string{a, b, c}, "key-a", a},
		{"middle of several", []string{a, b, c}, "key-b", b},
		{"last of several", []string{a, b, c}, "key-c", c},
		{"mismatch", []string{a, b}, "key-c", ""},
		{"hash as key", []string{a}, a, ""},
		{"empty key", []string{a, keyHash("")}, "", ""},
		{"no hashes", nil, "key-a", ""},
		{"upper-case hash", []string{a, strings.ToUpper(b)}, "key-b", b},
	} {
		if got, ok := MatchKeyHash(tt.hashes, tt.key); got != tt.want || ok != (tt.want != "") {
			t.Errorf("%s: %q %v, want %q", tt.name, got, ok, tt.want)
		}
	}
}

// Each tier refuses by itself: the client's /64, the network's /48, everyone's. A caller its own queue refused takes
// no place in the shared one, and another instance knows nothing of it.
func TestTurns(t *testing.T) {
	const free, held = time.Nanosecond, time.Hour
	wait := func(turns *Turns, peer string) bool {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		err := turns.Wait(r)
		te, throttled := errors.AsType[*ratelimit.ThrottledError](err)
		if err != nil && (!throttled || te.RetryAfter <= 0) {
			t.Fatalf("%s: %v", peer, err)
		}
		return err == nil
	}
	for _, tt := range []struct {
		name              string
		gap, netGap, all  time.Duration
		first, same, next string
	}{
		{"client", held, free, free, "[2001:db8:1:1::7]:1", "[2001:db8:1:1::8]:1", "[2001:db8:1:2::7]:1"},
		{"network", free, held, free, "192.0.2.1:1", "192.0.2.2:1", "198.51.100.1:1"},
		{"all", free, free, held, "192.0.2.1:1", "198.51.100.1:1", ""},
	} {
		// A free tier's queue is long, so two calls on one clock reading still pass; a held one's second call never.
		turns := NewTurns(0, tt.gap, tt.netGap, tt.all, time.Minute, time.Minute)
		if !wait(turns, tt.first) {
			t.Fatalf("%s: first refused", tt.name)
		}
		if wait(turns, tt.same) {
			t.Errorf("%s: second admitted", tt.name)
		}
		if tt.next != "" && !wait(turns, tt.next) {
			t.Errorf("%s: another one refused", tt.name)
		}
		if !wait(NewTurns(0, tt.gap, tt.netGap, tt.all, time.Minute, time.Minute), tt.same) {
			t.Errorf("%s: another instance shares the state", tt.name)
		}
	}
	turns := NewTurns(0, held, free, held, time.Minute, time.Minute)
	turns.All = ratelimit.NewThrottle(held, held) // room for exactly one more behind the first
	_ = wait(turns, "192.0.2.1:1")
	_ = wait(turns, "192.0.2.1:1")
	if d := turns.All.RetryAfter(""); d != 0 {
		t.Errorf("a client refused by its own queue took a shared place: %v", d)
	}
}
