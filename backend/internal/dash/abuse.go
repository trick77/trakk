package dash

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/trakk/backend/internal/abuse"
	"github.com/trick77/trakk/backend/internal/store"
)

// maxKeyProbes caps the distinct probe paths kept per key: the evidence shows a few, the rule needs two; a scanner
// walking thousands of /.git/ paths must not hold them all in memory.
const maxKeyProbes = 64

// abuseKey is one key's evidence being gathered: its probe paths as a set.
type abuseKey struct {
	abuse.Key
	probes map[string]bool
}

// AbuseKeys reads every configured site's address keys over [from, to), a UTC day per statement, and merges each key
// across the sites: its requests, the unknown automated ones (a day counts only when every request of the key that
// day is unknown or still pending, no person's among them), the most 429 answers it got on one UTC day, the most 404
// answers on one UTC day with that day's server-answered requests (each day summed over the sites, raw), its latest
// request, the domains it was seen on, the probe paths it got a 401, 403 or 404 on, and whether a human, a known bot,
// a monitor or an API client was seen on it. A day whose per-address rows the size cap cut is read from raw. complete
// is false when part of the range read as nothing: a day not read, a day whose raw (the probes, the errors) retention
// deleted.
func (s *Server) AbuseKeys(ctx context.Context, from, to time.Time) (keys []abuse.Key, complete bool, err error) {
	complete = true
	if !to.After(from) {
		return nil, complete, nil
	}
	merged := map[netip.Prefix]*abuseKey{}
	// A key's server answers per UTC day, summed over the sites: a scraper spread over four sites provokes their sum.
	type dayLoad struct{ tooMany, notFound, served int64 }
	days := map[netip.Prefix]map[int64]*dayLoad{}
	for _, site := range s.Sites.All() {
		q := &query{site: site, rng: "7d", loc: time.UTC, tz: "UTC", aud: "all", cmp: "off",
			p: period{Now: to, Bounds: []time.Time{from, to}, win: window{From: from, Closed: to, End: to}}}
		built, err := store.AggDaysIn(ctx, s.DB.DB, site.ID, ms(from)/dayMS, (ms(to)-1)/dayMS)
		if err != nil {
			return nil, false, err
		}
		// cut: the size cap took the day's per-address rows, its raw still there. rawGone: no probes and no classes
		// left to read, a cut day nothing at all.
		cut, rawGone := map[int64]bool{}, map[int64]bool{}
		for _, d := range built {
			switch {
			case !d.Raw:
				rawGone[d.Day], complete = true, false
			case d.AddrsCut:
				cut[d.Day] = true
			}
		}
		perSite := map[netip.Prefix]*abuseKey{}
		of := func(k string) *abuseKey {
			p, ok := keyPrefix(k)
			if !ok {
				return nil
			}
			e := perSite[p]
			if e == nil {
				e = &abuseKey{Key: abuse.Key{Prefix: p, Sites: []string{site.Domain}}}
				perSite[p] = e
			}
			return e
		}
		for _, pc := range pieces(from, to) {
			day := ms(pc[0]) / dayMS
			actors := map[string]*actor{}
			if cut[day] {
				// The rows the cap took are still in raw: read them there, not as a day of nothing.
				if err := s.actorPiece(ctx, q, pc[0], pc[1], day, map[uint64]struct{}{}, actors); err != nil {
					return nil, false, err
				}
			} else {
				var unread int
				if actors, unread, err = s.actorsRead(ctx, q, pc[0], pc[1], true); err != nil {
					return nil, false, err
				}
				if unread > 0 {
					complete = false
				}
			}
			classed, protected, err := s.classedKeys(ctx, site.ID, pc[0], pc[1])
			if err != nil {
				return nil, false, err
			}
			for k, a := range actors {
				e := of(k)
				if e == nil {
					continue
				}
				e.Requests += a.requests
				// Pending is only a class not given yet: with raw there, a key-day of unknown and pending requests
				// alone counts. With raw gone only the aggregates' latest class per part is left.
				unknown := !classed[k]
				if rawGone[day] {
					unknown = a.cls == store.ClsUnknown && !a.other
				}
				if unknown && !a.human {
					e.Unknown += a.requests
				}
				if last := time.UnixMilli(a.last); a.last > 0 && last.After(e.LastSeen) {
					e.LastSeen = last
				}
				e.Protects = e.Protects || a.human || protected[k] || (a.other && protects(a.cls))
				if a.asn != 0 {
					e.ASN = a.asn
				}
			}
			if err := s.probesIn(ctx, site.ID, pc[0], pc[1], func(k, path string) {
				if e := of(k); e != nil {
					if e.probes == nil {
						e.probes = map[string]bool{}
					}
					if len(e.probes) < maxKeyProbes {
						e.probes[path] = true
					}
				}
			}); err != nil {
				return nil, false, err
			}
			if err := s.errorsIn(ctx, site.ID, pc[0], pc[1], func(k string, tooMany, notFound, served int64) {
				p, ok := keyPrefix(k)
				if !ok {
					return
				}
				byDay := days[p]
				if byDay == nil {
					byDay = map[int64]*dayLoad{}
					days[p] = byDay
				}
				l := byDay[day]
				if l == nil {
					l = &dayLoad{}
					byDay[day] = l
				}
				l.tooMany += tooMany
				l.notFound += notFound
				l.served += served
			}); err != nil {
				return nil, false, err
			}
		}
		for p, e := range perSite {
			m := merged[p]
			if m == nil {
				merged[p] = e
				continue
			}
			m.Requests += e.Requests
			m.Unknown += e.Unknown
			m.Sites = append(m.Sites, e.Sites...)
			if e.LastSeen.After(m.LastSeen) {
				m.LastSeen = e.LastSeen
			}
			m.Protects = m.Protects || e.Protects
			if m.ASN == 0 {
				m.ASN = e.ASN
			}
			for path := range e.probes {
				if m.probes == nil {
					m.probes = map[string]bool{}
				}
				if len(m.probes) < maxKeyProbes {
					m.probes[path] = true
				}
			}
		}
	}
	keys = make([]abuse.Key, 0, len(merged))
	for p, e := range merged {
		if e.Requests == 0 && len(e.probes) == 0 {
			continue
		}
		// The day with most 429s; for 404s a day whose 404s are at least 30% of its served requests (mirrors
		// abuse.minNotFoundShare) over any day under it, then the most 404s, then the earliest: a busy day's many
		// 404s at a low share must not hide a day that qualifies, and map order must not pick its requests.
		notFoundDay, notFoundShare := int64(-1), false
		for d, l := range days[p] {
			e.TooMany = max(e.TooMany, l.tooMany)
			if l.notFound == 0 {
				continue
			}
			share := l.notFound*10 >= l.served*3
			better := notFoundDay < 0 || (share && !notFoundShare)
			if !better && share == notFoundShare {
				better = l.notFound > e.NotFound || (l.notFound == e.NotFound && d < notFoundDay)
			}
			if better {
				e.NotFound, e.NotFoundOf, notFoundDay, notFoundShare = l.notFound, l.served, d, share
			}
		}
		for path := range e.probes {
			e.Probes = append(e.Probes, path)
		}
		slices.Sort(e.Probes)
		slices.Sort(e.Sites)
		e.Sites = slices.Compact(e.Sites)
		keys = append(keys, e.Key)
	}
	slices.SortFunc(keys, func(a, b abuse.Key) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	return keys, complete, nil
}

// protects says whether a class rules its key out of the list: a person's, a known bot's, a monitor's, an API
// client's. Pending is not one: it is only a class not given yet.
func protects(cls int) bool {
	return cls == store.ClsHuman || cls == store.ClsBot || cls == store.ClsMonitor || cls == store.ClsAPI
}

// keyPrefix is an address key's prefix: an IPv4 address as its /32, "<v6>/64" (or a bare IPv6 address) as its /64.
func keyPrefix(key string) (netip.Prefix, bool) {
	if key == "" {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(key, "/64"))
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.PrefixFrom(a, 64).Masked(), true
}

// classedKeys is the address keys with an event of a given class (neither unknown nor pending) in [from, to), one
// piece, raw, and of those the ones with a known bot's, a monitor's or an API client's: an actor carries only its
// latest class, and a pending one hides an earlier known class.
func (s *Server) classedKeys(ctx context.Context, site int64, from, to time.Time) (classed, protected map[string]bool,
	err error) {
	rows, err := s.query(ctx, `SELECT ip_key, MAX(cls IN (`+strconv.Itoa(store.ClsBot)+`, `+
		strconv.Itoa(store.ClsMonitor)+`, `+strconv.Itoa(store.ClsAPI)+`)) FROM event
		WHERE site_id = ? AND ts >= ? AND ts < ? AND cls NOT IN (`+strconv.Itoa(store.ClsPending)+`, `+
		strconv.Itoa(store.ClsUnknown)+`) GROUP BY ip_key`, site, ms(from), ms(to))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	classed, protected = map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var k string
		var known bool
		if err := rows.Scan(&k, &known); err != nil {
			return nil, nil, err
		}
		classed[k], protected[k] = true, known
	}
	return classed, protected, rows.Err()
}

// probesIn hands fn each address key's probe paths (abuse.ProbePath, query cut off) that the server answered 401,
// 403 or 404 in [from, to), one piece, raw.
func (s *Server) probesIn(ctx context.Context, site int64, from, to time.Time, fn func(key, path string)) error {
	rows, err := s.query(ctx, `SELECT ip_key, path FROM event WHERE site_id = ? AND ts >= ? AND ts < ?
		AND source = 'server' AND status IN (401, 403, 404)`, site, ms(from), ms(to))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k, path string
		if err := rows.Scan(&k, &path); err != nil {
			return err
		}
		if !abuse.ProbePath(path) {
			continue
		}
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		fn(k, path)
	}
	return rows.Err()
}

// errorsIn hands fn each address key's 429 and 404 answers and all its server-answered requests in [from, to), one
// piece, raw.
func (s *Server) errorsIn(ctx context.Context, site int64, from, to time.Time,
	fn func(key string, tooMany, notFound, served int64)) error {
	rows, err := s.query(ctx, `SELECT ip_key, SUM(status = 429), SUM(status = 404), COUNT(*) FROM event
		WHERE site_id = ? AND ts >= ? AND ts < ? AND source = 'server' GROUP BY ip_key`, site, ms(from), ms(to))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k string
		var tooMany, notFound, served int64
		if err := rows.Scan(&k, &tooMany, &notFound, &served); err != nil {
			return err
		}
		fn(k, tooMany, notFound, served)
	}
	return rows.Err()
}
