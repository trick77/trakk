package abuse

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/trakk/backend/internal/store"
)

func TestTTL(t *testing.T) {
	tests := []struct {
		prefix string
		strike int
		want   time.Duration
	}{
		{"2001:db8:1:1::/64", 0, 3 * day},
		{"2001:db8:1:1::/64", 1, 3 * day},
		{"2001:db8:1:1::/64", 2, 14 * day},
		{"2001:db8:1:1::/64", 3, 60 * day},
		{"2001:db8:1:1::/64", 4, 180 * day},
		{"2001:db8:1:1::/64", 9, 180 * day},
		{"2001:db8:1::/56", 1, 1 * day},
		{"2001:db8:1::/48", 2, 3 * day},
		{"2001:db8::/36", 3, 14 * day},
		{"2001:db8::/36", 4, 60 * day},
		{"2001:db8::/36", 5, 180 * day},
		{"2001:db8::/36", 6, 180 * day},
		{"198.51.100.7/32", 1, 3 * day},
		{"198.51.100.7/32", 4, 180 * day},
		{"198.51.100.0/24", 1, 1 * day},
		{"198.51.100.0/24", 5, 180 * day},
	}
	for _, tt := range tests {
		if got := TTL(netip.MustParsePrefix(tt.prefix), tt.strike); got != tt.want {
			t.Errorf("TTL(%s, %d) = %v, want %v", tt.prefix, tt.strike, got, tt.want)
		}
	}
}

func TestMerge(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	ev := Evidence{Requests: 400, Keys: 1, Children: 1, Level: "addr"}
	evJSON, _ := json.Marshal(ev)
	// find is a finding on evidence of the last hour; old the same on evidence from before every listing's start.
	find := func(p, rule string) Finding {
		return Finding{Prefix: netip.MustParsePrefix(p), ASN: 64500, Rule: rule, Evidence: ev, LastSeen: ago(time.Hour)}
	}
	old := func(p, rule string) Finding {
		f := find(p, rule)
		f.LastSeen = ago(10 * day)
		return f
	}
	proposed := func(p string, strikes int) store.Abuser {
		return store.Abuser{Prefix: p, ASN: 64500, Rule: "scraper", Evidence: `{"old":1}`, Strikes: strikes,
			DecidedAt: ago(day)}
	}
	served := func(p string, strikes int, until time.Time) store.Abuser {
		return store.Abuser{Prefix: p, ASN: 64500, Rule: "scraper", Evidence: `{"old":1}`, Strikes: strikes,
			DecidedAt: ago(10 * day), ServedAt: ago(9 * day), UntilAt: until}
	}
	expired := func(p string, strikes int, at time.Time) store.Abuser {
		a := served(p, strikes, at)
		a.ExpiredAt = at
		return a
	}
	fresh := func(p, rule string, strikes int) store.Abuser {
		return store.Abuser{Prefix: p, ASN: 64500, Rule: rule, Evidence: string(evJSON), Strikes: strikes,
			DecidedAt: now}
	}

	tests := []struct {
		name     string
		rows     []store.Abuser
		found    []Finding
		complete bool
		put      []store.Abuser
		drop     []string
	}{
		{
			name: "a served row past its end expires by time alone, others stay",
			rows: []store.Abuser{
				served("2001:db8:1:1::/64", 1, ago(time.Hour)),
				served("2001:db8:1:2::/64", 1, now.Add(time.Hour)),
			},
			complete: true,
			put: []store.Abuser{func() store.Abuser {
				a := served("2001:db8:1:1::/64", 1, ago(time.Hour))
				a.ExpiredAt = now
				return a
			}()},
		},
		{
			name:     "an unserved first listing not found again is dropped",
			rows:     []store.Abuser{proposed("2001:db8:1:3::/64", 1)},
			complete: true,
			drop:     []string{"2001:db8:1:3::/64"},
		},
		{
			name:     "an unserved relisting not found again goes back to expired, its strikes kept",
			rows:     []store.Abuser{proposed("2001:db8:1:3::/64", 1), proposed("198.51.100.7/32", 3)},
			complete: true,
			put: []store.Abuser{func() store.Abuser {
				a := proposed("198.51.100.7/32", 2)
				a.ExpiredAt = now
				return a
			}()},
			drop: []string{"2001:db8:1:3::/64"},
		},
		{
			name:     "an incomplete pass keeps an unserved row",
			rows:     []store.Abuser{proposed("2001:db8:1:3::/64", 1)},
			complete: false,
		},
		{
			name:     "widening over an unserved narrower row carries its strikes and drops it",
			rows:     []store.Abuser{proposed("2001:db8:1:2::/64", 2)},
			found:    []Finding{find("2001:db8:1::/48", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("2001:db8:1::/48", "scraper", 2)},
			drop:     []string{"2001:db8:1:2::/64"},
		},
		{
			name:     "a finding inside an unserved wider row not found again replaces it",
			rows:     []store.Abuser{proposed("2001:db8:1::/48", 1)},
			found:    []Finding{find("2001:db8:1:1::/64", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("2001:db8:1:1::/64", "scraper", 1)},
			drop:     []string{"2001:db8:1::/48"},
		},
		{
			name:     "a row expiring this pass with only old evidence stays expired, strike unchanged",
			rows:     []store.Abuser{served("198.51.100.7/32", 2, ago(time.Hour))},
			found:    []Finding{old("198.51.100.7/32", "scraper")},
			complete: true,
			put: []store.Abuser{func() store.Abuser {
				a := served("198.51.100.7/32", 2, ago(time.Hour))
				a.ExpiredAt = now
				return a
			}()},
		},
		{
			name: "evidence seen at the first fetch itself is old",
			rows: []store.Abuser{expired("198.51.100.7/32", 2, ago(day))},
			found: []Finding{func() Finding {
				f := find("198.51.100.7/32", "scraper")
				f.LastSeen = ago(9 * day)
				return f
			}()},
			complete: true,
		},
		{
			name:     "a row expiring this pass with evidence after its first fetch relists at strike+1",
			rows:     []store.Abuser{served("198.51.100.7/32", 2, ago(time.Hour))},
			found:    []Finding{find("198.51.100.7/32", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("198.51.100.7/32", "scraper", 3)},
		},
		{
			name:     "widening over an expired narrower row on old evidence lists nothing",
			rows:     []store.Abuser{expired("2001:db8:1:1::/64", 2, ago(day))},
			found:    []Finding{old("2001:db8:1::/48", "scraper")},
			complete: true,
		},
		{
			name:     "an expired row found again takes a new strike with a fresh clock",
			rows:     []store.Abuser{expired("198.51.100.7/32", 2, ago(30*day))},
			found:    []Finding{find("198.51.100.7/32", "prober")},
			complete: true,
			put:      []store.Abuser{fresh("198.51.100.7/32", "prober", 3)},
		},
		{
			name:     "a live row found again refreshes evidence and keeps its clock",
			rows:     []store.Abuser{served("198.51.100.7/32", 2, now.Add(day))},
			found:    []Finding{find("198.51.100.7/32", "prober")},
			complete: true,
			put: []store.Abuser{func() store.Abuser {
				a := served("198.51.100.7/32", 2, now.Add(day))
				a.Evidence, a.Rule = string(evJSON), "prober"
				return a
			}()},
		},
		{
			name:     "a live row found unchanged writes nothing",
			rows:     []store.Abuser{fresh("198.51.100.7/32", "scraper", 1)},
			found:    []Finding{find("198.51.100.7/32", "scraper")},
			complete: true,
		},
		{
			name: "widening carries the strikes of expired and live narrower rows and drops them",
			rows: []store.Abuser{
				expired("2001:db8:1:1::/64", 2, ago(day)),
				served("2001:db8:1:2::/64", 1, now.Add(day)),
				served("2001:db8:2:1::/64", 5, now.Add(day)),
			},
			found:    []Finding{find("2001:db8:1::/48", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("2001:db8:1::/48", "scraper", 3)},
			drop:     []string{"2001:db8:1:1::/64", "2001:db8:1:2::/64"},
		},
		{
			name:     "widening over a live narrower row at strike 2 stays at strike 2",
			rows:     []store.Abuser{served("2001:db8:1:2::/64", 2, now.Add(day))},
			found:    []Finding{find("2001:db8:1::/48", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("2001:db8:1::/48", "scraper", 2)},
			drop:     []string{"2001:db8:1:2::/64"},
		},
		{
			name:     "a finding inside a live wider row is ignored",
			rows:     []store.Abuser{served("2001:db8:1::/48", 1, now.Add(day))},
			found:    []Finding{find("2001:db8:1:1::/64", "scraper")},
			complete: true,
		},
		{
			name:     "a finding inside an expired wider row is listed on its own",
			rows:     []store.Abuser{expired("2001:db8:1::/48", 1, ago(day))},
			found:    []Finding{find("2001:db8:1:1::/64", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("2001:db8:1:1::/64", "scraper", 1)},
		},
		{
			name:     "a new finding is strike 1",
			found:    []Finding{find("198.51.100.0/24", "scraper"), find("2001:db8:1:1::/64", "scraper")},
			complete: true,
			put: []store.Abuser{
				fresh("198.51.100.0/24", "scraper", 1),
				fresh("2001:db8:1:1::/64", "scraper", 1),
			},
		},
		{
			name: "an incomplete pass adds nothing but still expires",
			rows: []store.Abuser{
				served("2001:db8:1:1::/64", 1, ago(time.Hour)),
				expired("198.51.100.7/32", 1, ago(day)),
			},
			found: []Finding{find("2001:db8:1::/48", "scraper"), find("198.51.100.7/32", "scraper")},
			put: []store.Abuser{func() store.Abuser {
				a := served("2001:db8:1:1::/64", 1, ago(time.Hour))
				a.ExpiredAt = now
				return a
			}()},
		},
		{
			name: "history past Forget is dropped, younger history kept",
			rows: []store.Abuser{
				expired("198.51.100.7/32", 3, ago(Forget+time.Hour)),
				expired("198.51.100.8/32", 3, ago(Forget-time.Hour)),
			},
			complete: true,
			drop:     []string{"198.51.100.7/32"},
		},
		{
			name:     "a forgotten prefix found again starts over at strike 1, not dropped",
			rows:     []store.Abuser{expired("198.51.100.7/32", 3, ago(Forget+time.Hour))},
			found:    []Finding{find("198.51.100.7/32", "scraper")},
			complete: true,
			put:      []store.Abuser{fresh("198.51.100.7/32", "scraper", 1)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			put, drop := Merge(now, tt.rows, tt.found, tt.complete)
			if len(put) != 0 || len(tt.put) != 0 {
				if !reflect.DeepEqual(put, tt.put) {
					t.Errorf("put:\n got %+v\nwant %+v", put, tt.put)
				}
			}
			if !slices.Equal(drop, tt.drop) {
				t.Errorf("drop = %q, want %q", drop, tt.drop)
			}
		})
	}
}

func TestServe(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	row := func(p string, strikes int) store.Abuser {
		return store.Abuser{Prefix: p, ASN: 64500, Rule: "scraper", Strikes: strikes, DecidedAt: now.Add(-time.Hour)}
	}
	servedRow := func(p string) store.Abuser {
		a := row(p, 1)
		a.ServedAt, a.UntilAt = now.Add(-day), now.Add(2*day)
		return a
	}
	never := store.Abuser{Prefix: "203.0.113.0/24", ASN: 64999, Strikes: 1}
	gone := row("192.0.2.0/24", 1)
	gone.ExpiredAt = now.Add(-time.Hour)
	ended := servedRow("192.0.2.9/32")
	ended.UntilAt = now.Add(-time.Minute)
	rows := []store.Abuser{
		row("2001:db8:1::/48", 2),
		servedRow("2001:db8:1:1::/64"), // inside the /48
		row("2001:db8:2:1::/64", 1),
		servedRow("198.51.100.7/32"),
		row("198.51.100.0/24", 1), // holds .7
		row("192.0.2.1/32", 3),
		never, gone, ended,
	}
	skip := func(_ netip.Prefix, asn int64) bool { return asn == 64999 }

	lines, served := Serve(now, rows, skip)
	wantLines := []string{"192.0.2.1/32", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2:1::/64"}
	if !slices.Equal(lines, wantLines) {
		t.Errorf("lines = %q, want %q", lines, wantLines)
	}
	start := func(a store.Abuser, ttl time.Duration) store.Abuser {
		a.ServedAt, a.UntilAt = now, now.Add(ttl)
		return a
	}
	wantServed := []store.Abuser{
		start(row("192.0.2.1/32", 3), 60*day),
		start(row("198.51.100.0/24", 1), day),
		start(row("2001:db8:1::/48", 2), 3*day),
		start(row("2001:db8:2:1::/64", 1), 3*day),
	}
	if !reflect.DeepEqual(served, wantServed) {
		t.Errorf("served:\n got %+v\nwant %+v", served, wantServed)
	}

	// A wider row skipped leaves its narrower rows served.
	lines, _ = Serve(now, []store.Abuser{never, row("203.0.113.5/32", 1)}, skip)
	if !slices.Equal(lines, []string{"203.0.113.5/32"}) {
		t.Errorf("lines under a skipped row = %q", lines)
	}
}
