package dash

import (
	"context"
	"sync"
)

// storedOpenDays is how many days back from today the footer counts its raw on every load: the collector writes
// only today and yesterday, and a day without an agg_day row (not built yet) bumps no version when written to.
const storedOpenDays = 3

// storedCounts keeps per site the count of raw events on the days before the open ones. Counting all of a site's
// raw took most of the footer's answer (several hundred ms at 25 months, on every page and range); those days change
// only through what bumps their agg_day version (retention's cuts, a write to a built day), so the count is kept
// against the days' row count and version sum and taken again once either moves.
type storedCounts struct {
	mu sync.Mutex
	m  map[int64]storedCount
}

type storedCount struct {
	at storedAt
	n  int64
}

// forget drops a site's count: it has no raw left.
func (c *storedCounts) forget(site int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, site)
}

// storedAt is what a count was taken against.
type storedAt struct{ first, cutoff, days, version int64 }

// storedEvents is the site's raw events from first (its oldest ts) on, the closed days' part kept between loads.
func (s *Server) storedEvents(ctx context.Context, site, first int64) (int64, error) {
	now := max(s.now().UnixMilli(), first)
	cutoff := max((now/dayMS-storedOpenDays)*dayMS, first)
	var days, version int64
	if err := s.row(ctx, `SELECT COUNT(*), COALESCE(SUM(version), 0) FROM agg_day WHERE site_id = ? AND day >= ?
		AND day < ?`, site, first/dayMS, cutoff/dayMS).Scan(&days, &version); err != nil {
		return 0, err
	}
	at := storedAt{first: first, cutoff: cutoff, days: days, version: version}
	s.stored.mu.Lock()
	c, ok := s.stored.m[site]
	s.stored.mu.Unlock()
	old := c.n
	if !ok || c.at != at {
		// Taken against the versions read before it: a change meanwhile moves them, and the next load counts anew.
		n, err := s.countEvents(ctx, site, first, cutoff)
		if err != nil {
			return 0, err
		}
		old = n
		s.stored.mu.Lock()
		if s.stored.m == nil {
			s.stored.m = map[int64]storedCount{}
		}
		s.stored.m[site] = storedCount{at: at, n: n}
		s.stored.mu.Unlock()
	}
	open, err := s.countEvents(ctx, site, cutoff, now+1)
	if err != nil {
		return 0, err
	}
	return old + open, nil
}

// countEvents counts the site's raw events in [from, to) a day at a time, as every read of events: one COUNT over 25
// months is a read seconds long. The closed days' count is kept, so the many statements run once a day.
func (s *Server) countEvents(ctx context.Context, site, from, to int64) (int64, error) {
	var total int64
	for _, win := range windows(from, to, scanWindow) {
		var n int64
		if err := s.row(ctx, `SELECT COUNT(*) FROM event WHERE site_id = ? AND ts >= ? AND ts < ?`, site, win[0],
			win[1]).Scan(&n); err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}
