package abuse

import (
	"encoding/json"
	"net/netip"
	"sort"
	"time"

	"github.com/trick77/trakk/backend/internal/store"
)

// Forget is how long a prefix's strike history is kept after its listing expired, so a return counts as a strike.
const Forget = 365 * 24 * time.Hour

const day = 24 * time.Hour

// ttls is the listing ladder. A single key starts at its second step, a wider prefix at its first: a wider listing
// hides the humans sharing it too.
var ttls = []time.Duration{1 * day, 3 * day, 14 * day, 60 * day, 180 * day}

// TTL is the listing time of strike n (1-based) for prefix p: 3d, 14d, 60d, then 180d; a prefix wider than /64 (v6)
// or /32 (v4) starts one step lower (1d, 3d, 14d, 60d, 180d), it hides humans too.
func TTL(p netip.Prefix, strike int) time.Duration {
	i := max(strike, 1) - 1
	if !wider(p) {
		i++
	}
	return ttls[min(i, len(ttls)-1)]
}

// wider reports whether p spans more than one address key.
func wider(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 32
	}
	return p.Bits() < 64
}

type row struct {
	a      store.Abuser
	p      netip.Prefix
	ok     bool // prefix parsed
	stored bool // read from the store, not created by this pass
	dirty  bool
	gone   bool
}

func (r *row) active() bool { return r.ok && !r.gone }

// since is when the row's listing started: its first fetch, its decision while never served.
func (r *row) since() time.Time {
	if !r.a.ServedAt.IsZero() {
		return r.a.ServedAt
	}
	return r.a.DecidedAt
}

// Merge folds a pass's findings into the stored rows. complete false (a site's read was partial) adds nothing new
// and drops nothing; expiry still runs. A complete pass drops a live row never served that it did not find again:
// unserved, it is a proposal that follows the evidence, not a listing; a relisting (strike 2 on) goes back to
// expired at the strike before instead, so its history stays. An expired row takes a new strike only on
// evidence newer than its listing's start: the window still holds what listed it.
func Merge(now time.Time, rows []store.Abuser, found []Finding, complete bool) (put []store.Abuser, drop []string) {
	rs := make([]*row, 0, len(rows)+len(found))
	for _, a := range rows {
		p, err := netip.ParsePrefix(a.Prefix)
		rs = append(rs, &row{a: a, p: p.Masked(), ok: err == nil, stored: true})
	}

	for _, r := range rs {
		// Time only: a listed abuser sends nothing, silence proves nothing.
		if r.a.Live() && !r.a.UntilAt.IsZero() && !r.a.UntilAt.After(now) {
			r.a.ExpiredAt, r.dirty = now, true
		}
		if !r.a.Live() && r.a.ExpiredAt.Before(now.Add(-Forget)) {
			r.gone = true
		}
	}

	if complete {
		foundAt := map[netip.Prefix]bool{}
		for _, f := range found {
			foundAt[f.Prefix.Masked()] = true
		}
		// A proposal not found again is no listing: it covers nothing, below it is dropped.
		proposal := func(r *row) bool { return r.a.Live() && r.a.ServedAt.IsZero() && !foundAt[r.p] }
		for _, f := range found {
			p := f.Prefix.Masked()
			if !p.IsValid() {
				continue
			}
			ev, _ := json.Marshal(f.Evidence)
			var same *row
			var narrower []*row
			covered, stale, strikes := false, false, 1
			for _, r := range rs {
				if !r.active() {
					continue
				}
				switch {
				case r.p == p:
					same = r
				case r.p.Bits() < p.Bits() && r.p.Contains(p.Addr()):
					covered = covered || (r.a.Live() && !proposal(r))
				case r.p.Bits() > p.Bits() && p.Contains(r.p.Addr()):
					narrower = append(narrower, r)
					s := r.a.Strikes
					if !r.a.Live() {
						s++
						stale = stale || !f.LastSeen.After(r.since())
					}
					strikes = max(strikes, s)
				}
			}
			if same != nil && !same.a.Live() && !f.LastSeen.After(same.since()) {
				stale = true
			}
			if covered || stale {
				continue
			}
			for _, r := range narrower {
				r.gone = true
			}
			if same != nil && same.a.Live() {
				if same.a.Evidence != string(ev) || same.a.ASN != f.ASN || same.a.Rule != f.Rule {
					same.a.Evidence, same.a.ASN, same.a.Rule, same.dirty = string(ev), f.ASN, f.Rule, true
				}
				continue
			}
			if same == nil {
				same = &row{p: p, ok: true}
				rs = append(rs, same)
			} else {
				strikes = max(strikes, same.a.Strikes+1)
			}
			same.a = store.Abuser{
				Prefix: p.String(), ASN: f.ASN, Rule: f.Rule, Evidence: string(ev), Strikes: strikes, DecidedAt: now,
			}
			same.dirty = true
		}
		for _, r := range rs {
			if !r.active() || !proposal(r) {
				continue
			}
			if r.a.Strikes > 1 {
				// A relisting not fetched yet: back to the expired row it was, its strike history kept.
				r.a.Strikes--
				r.a.ExpiredAt, r.dirty = now, true
				continue
			}
			r.gone = true
		}
	}

	var keep []*row
	written := map[string]bool{}
	for _, r := range rs {
		if !r.gone && r.dirty {
			keep = append(keep, r)
			written[r.a.Prefix] = true
		}
	}
	for _, r := range rs {
		// A forgotten row found again is overwritten by its new row, not dropped.
		if r.gone && r.stored && !written[r.a.Prefix] {
			drop = append(drop, r.a.Prefix)
		}
	}
	sort.Slice(keep, func(i, j int) bool { return lessPrefix(keep[i].p, keep[j].p) })
	for _, r := range keep {
		put = append(put, r.a)
	}
	sort.Strings(drop)
	return put, drop
}

// Serve returns the lines to hand out and the rows whose first fetch this is (ServedAt/UntilAt set).
func Serve(now time.Time, rows []store.Abuser, skip func(p netip.Prefix, asn int64) bool) (lines []string, served []store.Abuser) {
	var rs []*row
	for _, a := range rows {
		p, err := netip.ParsePrefix(a.Prefix)
		if err != nil || !a.Live() || (!a.UntilAt.IsZero() && !a.UntilAt.After(now)) {
			continue
		}
		p = p.Masked()
		if skip != nil && skip(p, a.ASN) {
			continue
		}
		rs = append(rs, &row{a: a, p: p, ok: true})
	}
	// Widest first, so a prefix inside a served one (or a duplicate) is left out.
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].p.Bits() < rs[j].p.Bits() })
	var kept []*row
	for _, r := range rs {
		inside := false
		for _, w := range kept {
			if w.p.Contains(r.p.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			kept = append(kept, r)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return lessPrefix(kept[i].p, kept[j].p) })
	for _, r := range kept {
		lines = append(lines, r.p.String())
		if r.a.ServedAt.IsZero() {
			r.a.ServedAt, r.a.UntilAt = now, now.Add(TTL(r.p, r.a.Strikes))
			served = append(served, r.a)
		}
	}
	return lines, served
}
