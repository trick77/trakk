package abuse

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	// minProbes: one 4xx on /.env is a typo or a stale link; two distinct probe targets are a scan. WordPress's own
	// endpoints count only on a key nobody protects: a site's owner gets 403s there from a security plugin.
	minProbes = 2
	// scrapeMinRequests and scrapeMinPace match dash/block.go's blockMinRequests and blockMinPace: one key alone is
	// listed only at the volume the dashboard already proposes to block.
	scrapeMinRequests = 300
	scrapeMinPace     = 0.1
	// minShare: a wider prefix holds strangers too; nine in ten of its requests automated keeps people out.
	minShare = 0.90
	// wideMinUnknown: a wider level needs the volume of one blockable key, unless a prober is inside.
	wideMinUnknown = 300
	// minChildren56, minChildren48, minChildren24, minChildrenAnnounced: one suspect key is listed as itself, a
	// wider level needs several distinct suspect children so one tenant does not list its neighbours.
	minChildren56        = 2
	minChildren48        = 3
	minChildren24        = 3
	minChildrenAnnounced = 3
	// minAnnouncedBits4, minAnnouncedBits6: an announced prefix wider than these is a carrier's aggregate, not a
	// tenant's range.
	minAnnouncedBits4 = 16
	minAnnouncedBits6 = 32
	// maxEvidenceProbes keeps a row's evidence small: the first few paths show what was probed.
	maxEvidenceProbes = 20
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
	PeakDay   int64        // most unknown requests on one UTC day
	PeakMS    int64        // active ms of that day (pace = PeakDay / (PeakMS/1000))
	Probes    []string     // distinct probe paths it got a 4xx on
	Protects  bool         // a human, known bot, monitor or api client was seen on this key in the window
	LastSeen  time.Time    // the key's latest request in the window
}

// Evidence is what a finding rests on, stored as JSON with the row.
type Evidence struct {
	Requests int64    `json:"requests"`
	Keys     int      `json:"keys"`
	Children int      `json:"children"`
	Probes   []string `json:"probes,omitempty"`
	Level    string   `json:"level"`
}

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

func (k *Key) suspect() bool {
	return k.prober() || (k.Requests > 0 && k.Unknown == k.Requests && !k.Protects)
}

func (k *Key) protector() bool { return k.Protects && !k.prober() }

func (k *Key) scraper() bool {
	return k.suspect() && k.PeakDay >= scrapeMinRequests &&
		float64(k.PeakDay)*1000/float64(max(k.PeakMS, 1000)) >= scrapeMinPace
}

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

func minChildren(name string) int {
	switch name {
	case level56:
		return minChildren56
	case level48:
		return minChildren48
	case level24:
		return minChildren24
	case levelAnnounced:
		return minChildrenAnnounced
	}
	return 1
}

type stats struct {
	pass           bool
	requests       int64
	keys, children int
	prober         bool
	probes         []string
	lastSeen       time.Time // the suspect keys' latest request
}

type decider struct {
	keys  []Key // sorted by address
	cache map[level]*stats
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
	var automated, suspUnknown int64
	protector, allHosting := false, true
	children := map[netip.Prefix]bool{}
	probes := map[string]bool{}
	for i := range in {
		k := &in[i]
		s.requests += k.Requests
		automated += k.automated()
		protector = protector || k.protector()
		allHosting = allHosting && k.Kind == kindHosting
		if k.prober() {
			s.prober = true
		}
		if k.suspect() {
			suspUnknown += k.Unknown
			children[child(k, l.name)] = true
			if k.LastSeen.After(s.lastSeen) {
				s.lastSeen = k.LastSeen
			}
		}
		for _, p := range k.Probes {
			probes[p] = true
		}
	}
	s.keys, s.children = len(in), len(children)
	for p := range probes {
		s.probes = append(s.probes, p)
	}
	slices.Sort(s.probes)
	if len(s.probes) > maxEvidenceProbes {
		s.probes = s.probes[:maxEvidenceProbes]
	}
	if l.name == levelAddr {
		// The key alone: a scraper or a prober, whatever its neighbours.
		for i := range in {
			s.pass = s.pass || in[i].scraper() || in[i].prober()
		}
		return s
	}
	wide := l.name == levelAnnounced || l.name == level24 || l.name == level48
	s.pass = !protector && s.requests > 0 && float64(automated) >= minShare*float64(s.requests) &&
		s.children >= minChildren(l.name) && (suspUnknown >= wideMinUnknown || s.prober) &&
		(!wide || allHosting)
	return s
}

// Decide lists the widest prefixes the rules allow; skip(p, asn) true means p may not be listed (never-list), a
// narrower level is tried instead.
func Decide(keys []Key, skip func(p netip.Prefix, asn int64) bool) []Finding {
	d := &decider{cache: map[level]*stats{}}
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
		asn int64
	}
	var picks []pick
	seen := map[netip.Prefix]bool{}
	for i := range d.keys {
		k := &d.keys[i]
		if !k.suspect() {
			continue
		}
		ls := levels(k)
		for j := len(ls) - 1; j >= 0; j-- {
			l := ls[j]
			if !d.stats(l).pass || (skip != nil && skip(l.p, k.ASN)) {
				continue
			}
			if !seen[l.p] {
				seen[l.p] = true
				picks = append(picks, pick{l, k.ASN})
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
		out = append(out, Finding{Prefix: p.p, ASN: p.asn, Rule: rule, Evidence: Evidence{
			Requests: s.requests, Keys: s.keys, Children: s.children, Probes: s.probes, Level: p.name,
		}, LastSeen: s.lastSeen})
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
