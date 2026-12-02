package abuse

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// DefaultTooMany is the 429s on one UTC day that make an offender when Decide is given none
// (BACKEND_ABUSERS_TOO_MANY): the site told it to slow down, twenty times in a day it did not.
const DefaultTooMany = 20

const (
	// minProbes: one 4xx on /.env is a typo or a stale link; two distinct probe targets are a scan. WordPress's own
	// endpoints count only on a key nobody protects: a site's owner gets 403s there from a security plugin.
	minProbes = 2
	// minNotFound, minNotFoundShare: a person's stale links stay a handful; a scanner guessing URLs misses at a high
	// share.
	minNotFound      = 50
	minNotFoundShare = 0.30
	// minShare: a wider prefix holds strangers too; nine in ten of its requests automated keeps people out.
	minShare = 0.90
	// minChildren56, minChildren48, minChildren24: one suspect key is listed as itself, a wider level needs several
	// distinct suspect children so one tenant does not list its neighbours. The announced level's scale with its size.
	minChildren56 = 2
	minChildren48 = 3
	minChildren24 = 3
	// minAnnouncedBits4, minAnnouncedBits6: an announced prefix wider than these is a carrier's aggregate, not a
	// tenant's range.
	minAnnouncedBits4 = 16
	minAnnouncedBits6 = 32
	// maxEvidenceProbes keeps a row's evidence small: the first few paths show what was probed.
	maxEvidenceProbes = 20
	// maxEvidenceSites caps a row's sites the same way.
	maxEvidenceSites = 10
	// kindHosting is the only network kind listed wider than a /48 or a /24: elsewhere a range is people (CGNAT).
	kindHosting = "hosting"
)

// Level names in Evidence.Level.
const (
	levelAddr      = "addr"
	level56        = "/56"
	level48        = "/48"
	level24        = "/24"
	levelAnnounced = "announced"
)

// Key is one address key's evidence over the window, merged across sites.
type Key struct {
	Prefix    netip.Prefix // the key: v4 /32 or v6 /64
	ASN       int64
	Kind      string       // refdata.NetworkKind of the ASN: "hosting", "isp", ...
	Announced netip.Prefix // announced prefix holding the key; invalid when unknown
	Requests  int64        // every request in the window
	Unknown   int64        // requests classed unknown automated (pending counts as unknown)
	// TooMany, NotFound, NotFoundOf: summed over the sites per UTC day, then the window's busiest day.
	TooMany    int64     // most 429 answers on one UTC day
	NotFound   int64     // most 404 answers on one UTC day
	NotFoundOf int64     // the server-answered requests of NotFound's day
	Probes     []string  // distinct probe paths it got a 4xx on
	Protects   bool      // a human, known bot, monitor or api client was seen on this key in the window
	LastSeen   time.Time // the key's latest request in the window
	Sites      []string  // domains the key was seen on, sorted
}

// Evidence is what a finding rests on, stored as JSON with the row.
type Evidence struct {
	Requests int64    `json:"requests"`
	Keys     int      `json:"keys"`
	Children int      `json:"children"`
	Probes   []string `json:"probes,omitempty"`
	Level    string   `json:"level"`
	// Share is the listed prefix's automated requests over all its requests, 0..1.
	Share float64 `json:"share"`
	// Sites is the domains its keys were seen on, sorted, at most maxEvidenceSites.
	Sites []string `json:"sites,omitempty"`
	// Wider is why the next wider level of the ladder was not listed (a Wider* constant), "" when the listed level
	// is the ladder's widest; WiderPrefix is that level.
	Wider       string `json:"wider,omitempty"`
	WiderPrefix string `json:"wider_prefix,omitempty"`
	// TooMany and NotFound are the suspect keys' TooMany and NotFound inside the listed prefix, summed.
	TooMany  int64 `json:"too_many,omitempty"`
	NotFound int64 `json:"not_found,omitempty"`
	// LastSeen is the suspect keys' latest request inside the prefix, Unix milliseconds; 0 for evidence written
	// before it existed.
	LastSeen int64 `json:"last_seen,omitempty"`
}

// Reasons in Evidence.Wider, the first one the next wider level failed.
const (
	WiderPerson   = "person"   // a protector inside
	WiderShare    = "share"    // automated share under minShare
	WiderChildren = "children" // too few distinct suspect children
	WiderNever    = "never"    // the never-list refused it
	WiderKind     = "kind"     // the network kind caps the width: not hosting
	WiderFloor    = "floor"    // the announced prefix is a carrier's aggregate, or not wider
)

// Finding is one prefix to list.
type Finding struct {
	Prefix   netip.Prefix
	ASN      int64
	Rule     string // "scraper" or "prober"
	Evidence Evidence
	// LastSeen is the latest request of the suspect keys inside Prefix: evidence no newer than a listing's start is
	// what listed it, not a return.
	LastSeen time.Time
}

// prober is a key with minProbes distinct strong probe paths, or with minProbes distinct probe paths of any kind
// when nobody protects it.
func (k *Key) prober() bool {
	if len(k.Probes) < minProbes {
		return false
	}
	strong, all := map[string]bool{}, map[string]bool{}
	for _, p := range k.Probes {
		ok, wp := probeKind(p)
		if !ok {
			continue
		}
		p = strings.ToLower(p)
		all[p] = true
		if !wp {
			strong[p] = true
		}
	}
	return len(strong) >= minProbes || (!k.Protects && len(all) >= minProbes)
}

// offender is a key the sites answered with errors it provoked: many 429s on a day, or many 404s at a high share of
// that day's requests.
func (k *Key) offender(tooMany int64) bool {
	return k.TooMany >= tooMany ||
		(k.NotFound >= minNotFound && float64(k.NotFound) >= minNotFoundShare*float64(k.NotFoundOf))
}

// suspect is a prober, or an unknown automated key nobody protects that provoked errors. Volume alone never makes
// one: a polite crawler missing from the bot list (no IP list published) is not listed.
func (k *Key) suspect(tooMany int64) bool {
	return k.prober() || (k.Requests > 0 && k.Unknown == k.Requests && !k.Protects && k.offender(tooMany))
}

func (k *Key) protector() bool { return k.Protects && !k.prober() }

// automated is the key's requests counted as automated: a prober's all of them, whatever their class.
func (k *Key) automated() int64 {
	if k.prober() {
		return k.Requests
	}
	return k.Unknown
}

type level struct {
	p    netip.Prefix
	name string
}

// levels are the key's candidate prefixes, narrowest first, within the width cap of its network kind.
func levels(k *Key) []level {
	a := k.Prefix.Addr()
	hosting := k.Kind == kindHosting
	var out []level
	var minBits int
	if a.Is4() {
		out = append(out, level{netip.PrefixFrom(a, 32), levelAddr})
		if !hosting {
			return out
		}
		out = append(out, level{netip.PrefixFrom(a, 24).Masked(), level24})
		minBits = minAnnouncedBits4
	} else {
		out = append(out, level{netip.PrefixFrom(a, 64), levelAddr}, level{netip.PrefixFrom(a, 56).Masked(), level56})
		if !hosting {
			return out
		}
		out = append(out, level{netip.PrefixFrom(a, 48).Masked(), level48})
		minBits = minAnnouncedBits6
	}
	if an := k.Announced.Masked(); an.IsValid() && an.Addr().Is4() == a.Is4() && an.Contains(a) &&
		an.Bits() < out[len(out)-1].p.Bits() && an.Bits() >= minBits {
		out = append(out, level{an, levelAnnounced})
	}
	return out
}

// child is the unit a level counts distinct suspect children in.
func child(k *Key, name string) netip.Prefix {
	if name != levelAnnounced {
		return k.Prefix
	}
	a := k.Prefix.Addr()
	if a.Is4() {
		return netip.PrefixFrom(a, 24).Masked()
	}
	return netip.PrefixFrom(a, 48).Masked()
}

func minChildren(l level) int {
	switch l.name {
	case level56:
		return minChildren56
	case level48:
		return minChildren48
	case level24:
		return minChildren24
	case levelAnnounced:
		return minChildrenAnnounced(l.p)
	}
	return 1
}

// minChildrenAnnounced is the distinct suspect /24s (v4) or /48s (v6) an announced prefix needs: one in sixteen of
// its blocks, at least 3. A /16 with 3 suspect /24s lists those, not 256 /24s of strangers. levels() keeps v4 at
// /16 or narrower and v6 at /32 or narrower: at most 65536 blocks.
func minChildrenAnnounced(p netip.Prefix) int {
	var blocks int
	if p.Addr().Is4() {
		blocks = 1 << max(24-p.Bits(), 0)
	} else {
		blocks = 1 << max(48-p.Bits(), 0)
	}
	return max(3, (blocks+15)/16)
}

// beyond is the level past the end of the key's ladder and why levels() stopped short of it: the network kind for a
// key not hosting, the announced prefix's floor for a hosting key whose announced prefix levels() left out. ok false:
// the ladder ends where the rules end (hosting, announced listed or unknown).
func beyond(k *Key, ls []level) (p netip.Prefix, reason string, ok bool) {
	a := k.Prefix.Addr()
	if k.Kind != kindHosting {
		if a.Is4() {
			return netip.PrefixFrom(a, 24).Masked(), WiderKind, true
		}
		return netip.PrefixFrom(a, 48).Masked(), WiderKind, true
	}
	if ls[len(ls)-1].name == levelAnnounced {
		return netip.Prefix{}, "", false
	}
	if an := k.Announced.Masked(); an.IsValid() && an.Addr().Is4() == a.Is4() && an.Contains(a) {
		return an, WiderFloor, true
	}
	return netip.Prefix{}, "", false
}

type stats struct {
	pass           bool
	fail           string // the first Wider* reason a wider level failed on; "" when it passed or for levelAddr
	requests       int64
	automated      int64
	keys, children int
	prober         bool
	probes         []string
	sites          []string
	lastSeen       time.Time // the suspect keys' latest request
	tooMany        int64     // the suspect keys' TooMany, summed
	notFound       int64     // the suspect keys' NotFound, summed
	asns           []int64   // the distinct ASNs of the keys inside, sorted, 0 left out
}

// refused is true when skip refuses level l for the key's ASN or for any ASN of a key inside it: a range sub-allocated
// to our own network sits inside another network's /24 or /48.
func (d *decider) refused(l level, asn int64, skip func(p netip.Prefix, asn int64) bool) bool {
	if skip == nil {
		return false
	}
	if skip(l.p, asn) {
		return true
	}
	for _, a := range d.stats(l).asns {
		if a != asn && skip(l.p, a) {
			return true
		}
	}
	return false
}

type decider struct {
	keys    []Key // sorted by address
	cache   map[level]*stats
	tooMany int64 // Key.offender's 429 threshold
}

// inside is the keys whose address p holds.
func (d *decider) inside(p netip.Prefix) []Key {
	lo := sort.Search(len(d.keys), func(i int) bool { return d.keys[i].Prefix.Addr().Compare(p.Addr()) >= 0 })
	hi := lo
	for hi < len(d.keys) && p.Contains(d.keys[hi].Prefix.Addr()) {
		hi++
	}
	return d.keys[lo:hi]
}

func (d *decider) stats(l level) *stats {
	if s, ok := d.cache[l]; ok {
		return s
	}
	s := &stats{}
	d.cache[l] = s
	in := d.inside(l.p)
	var automated int64
	protector, allHosting := false, true
	children := map[netip.Prefix]bool{}
	probes, sites := map[string]bool{}, map[string]bool{}
	for i := range in {
		k := &in[i]
		if k.ASN != 0 && !slices.Contains(s.asns, k.ASN) {
			s.asns = append(s.asns, k.ASN)
		}
		s.requests += k.Requests
		automated += k.automated()
		protector = protector || k.protector()
		allHosting = allHosting && k.Kind == kindHosting
		if k.prober() {
			s.prober = true
		}
		if k.suspect(d.tooMany) {
			s.tooMany += k.TooMany
			s.notFound += k.NotFound
			children[child(k, l.name)] = true
			if k.LastSeen.After(s.lastSeen) {
				s.lastSeen = k.LastSeen
			}
		}
		for _, p := range k.Probes {
			probes[p] = true
		}
		for _, site := range k.Sites {
			sites[site] = true
		}
	}
	slices.Sort(s.asns)
	s.automated = automated
	s.keys, s.children = len(in), len(children)
	for site := range sites {
		s.sites = append(s.sites, site)
	}
	slices.Sort(s.sites)
	if len(s.sites) > maxEvidenceSites {
		s.sites = s.sites[:maxEvidenceSites]
	}
	for p := range probes {
		s.probes = append(s.probes, p)
	}
	slices.Sort(s.probes)
	if len(s.probes) > maxEvidenceProbes {
		s.probes = s.probes[:maxEvidenceProbes]
	}
	if l.name == levelAddr {
		// The key alone: a suspect (an offender or a prober), whatever its neighbours.
		for i := range in {
			s.pass = s.pass || in[i].suspect(d.tooMany)
		}
		return s
	}
	wide := l.name == levelAnnounced || l.name == level24 || l.name == level48
	switch {
	case protector:
		s.fail = WiderPerson
	case s.requests <= 0 || float64(automated) < minShare*float64(s.requests):
		s.fail = WiderShare
	case s.children < minChildren(l):
		s.fail = WiderChildren
	case wide && !allHosting:
		s.fail = WiderKind
	}
	s.pass = s.fail == ""
	return s
}

// wider is the next level past ls[j] on the key's ladder and the first reason it was not listed; "" and no prefix
// when ls[j] is the widest the rules allow.
func (d *decider) wider(k *Key, ls []level, j int, skip func(p netip.Prefix, asn int64) bool) (string, netip.Prefix) {
	if j+1 >= len(ls) {
		if p, reason, ok := beyond(k, ls); ok {
			return reason, p
		}
		return "", netip.Prefix{}
	}
	l := ls[j+1]
	if s := d.stats(l); !s.pass {
		return s.fail, l.p
	}
	if d.refused(l, k.ASN, skip) {
		return WiderNever, l.p
	}
	// Unreachable: Decide tries the wider level first and would have listed it.
	return "", netip.Prefix{}
}

// Decide lists the widest prefixes the rules allow; skip(p, asn) true means p may not be listed (never-list), a
// narrower level is tried instead. tooMany is the 429s on one UTC day that make an offender, below 1 DefaultTooMany.
func Decide(keys []Key, skip func(p netip.Prefix, asn int64) bool, tooMany int64) []Finding {
	if tooMany < 1 {
		tooMany = DefaultTooMany
	}
	d := &decider{cache: map[level]*stats{}, tooMany: tooMany}
	for _, k := range keys {
		if !k.Prefix.IsValid() {
			continue
		}
		a := k.Prefix.Addr().Unmap()
		if a.Is4() {
			k.Prefix = netip.PrefixFrom(a, 32)
		} else {
			k.Prefix = netip.PrefixFrom(a, 64).Masked()
		}
		d.keys = append(d.keys, k)
	}
	sort.SliceStable(d.keys, func(i, j int) bool { return d.keys[i].Prefix.Addr().Less(d.keys[j].Prefix.Addr()) })

	type pick struct {
		level
		asn         int64
		wider       string
		widerPrefix netip.Prefix
	}
	var picks []pick
	seen := map[netip.Prefix]bool{}
	for i := range d.keys {
		k := &d.keys[i]
		if !k.suspect(d.tooMany) {
			continue
		}
		ls := levels(k)
		for j := len(ls) - 1; j >= 0; j-- {
			l := ls[j]
			if !d.stats(l).pass || d.refused(l, k.ASN, skip) {
				continue
			}
			if !seen[l.p] {
				seen[l.p] = true
				why, wp := d.wider(k, ls, j, skip)
				picks = append(picks, pick{l, k.ASN, why, wp})
			}
			break
		}
	}

	// Widest first, so a prefix covered by a kept one is dropped.
	sort.SliceStable(picks, func(i, j int) bool { return picks[i].p.Bits() < picks[j].p.Bits() })
	var kept []pick
	for _, p := range picks {
		if !slices.ContainsFunc(kept, func(w pick) bool { return w.p.Contains(p.p.Addr()) }) {
			kept = append(kept, p)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return lessPrefix(kept[i].p, kept[j].p) })

	out := make([]Finding, 0, len(kept))
	for _, p := range kept {
		s := d.stats(p.level)
		rule := "scraper"
		if s.prober {
			rule = "prober"
		}
		ev := Evidence{Requests: s.requests, Keys: s.keys, Children: s.children, Probes: s.probes, Level: p.name,
			Sites: s.sites, Wider: p.wider, TooMany: s.tooMany, NotFound: s.notFound}
		if s.requests > 0 {
			ev.Share = min(1, float64(s.automated)/float64(s.requests))
		}
		if !s.lastSeen.IsZero() {
			ev.LastSeen = s.lastSeen.UnixMilli()
		}
		if p.widerPrefix.IsValid() {
			ev.WiderPrefix = p.widerPrefix.String()
		}
		out = append(out, Finding{Prefix: p.p, ASN: p.asn, Rule: rule, Evidence: ev, LastSeen: s.lastSeen})
	}
	return out
}

// lessPrefix orders v4 before v6, then by address, then wider first.
func lessPrefix(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}

type probe struct {
	path   string // lower case
	prefix bool   // true: path is a prefix; false: exact
	// wp: one of WordPress's own endpoints, which a site's owner gets a 403 on from a security plugin. wp-config.php
	// is not: WordPress never serves it.
	wp bool
}

// probes are the targets scanners request on any host, sorted by path. Data, not code per scanner: a new target is
// a line here.
var probes = []probe{
	{"/.aws/", true, false},
	{"/.ds_store", false, false},
	{"/.env", false, false},
	{"/.env.", true, false},
	{"/.git/", true, false},
	{"/.htaccess", false, false},
	{"/.htpasswd", false, false},
	{"/.ssh/", true, false},
	{"/.svn/", true, false},
	{"/actuator/", true, false},
	{"/admin.php", false, false},
	{"/boaform/", true, false},
	{"/cgi-bin/", true, false},
	{"/config.php", false, false},
	{"/info.php", false, false},
	{"/phpinfo.php", false, false},
	{"/phpmyadmin/", true, false},
	{"/server-status", false, false},
	{"/shell.php", false, false},
	{"/vendor/phpunit/", true, false},
	{"/wp-admin/", true, true},
	{"/wp-config.php", false, false},
	{"/wp-login.php", false, true},
	{"/xmlrpc.php", false, true},
}

// ProbePath is true when path (no query) is a probe target: .env, .git, wp-login, ...
func ProbePath(path string) bool {
	ok, _ := probeKind(path)
	return ok
}

// probeKind is whether path (query cut off) is a probe target, and whether that target is a WordPress endpoint.
func probeKind(path string) (ok, wp bool) {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.ToLower(path)
	for _, p := range probes {
		if path == p.path || (p.prefix && strings.HasPrefix(path, p.path)) {
			return true, p.wp
		}
	}
	return false, false
}
