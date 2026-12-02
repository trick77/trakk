package dash

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"time"

	"github.com/trick77/trakk/backend/internal/abuse"
	"github.com/trick77/trakk/backend/internal/apix"
	"github.com/trick77/trakk/backend/internal/store"
)

// maxExpiredAbusers caps the expired rows the abusers endpoint shows, the latest expiry first.
const maxExpiredAbusers = 50

// abuserRow is one prefix of the abusers list as the dashboard shows it.
type abuserRow struct {
	Prefix   string   `json:"prefix"`
	ASN      int64    `json:"asn"`
	Network  string   `json:"network"`
	Kind     string   `json:"kind"`
	Rule     string   `json:"rule"`
	Level    string   `json:"level"`
	Requests int64    `json:"requests"`
	Keys     int      `json:"keys"`
	Children int      `json:"children"`
	Probes   []string `json:"probes"`
	Share    float64  `json:"share"`
	Sites    []string `json:"sites"`
	// TooMany and NotFound are the evidence's 429s and 404s, 0 when none.
	TooMany  int64 `json:"too_many"`
	NotFound int64 `json:"not_found"`
	// Wider is why the next wider level was not listed (abuse.Wider*), "" when none is left; WiderPrefix that level.
	Wider       string `json:"wider"`
	WiderPrefix string `json:"wider_prefix"`
	Strikes     int    `json:"strikes"`
	DecidedAt   any    `json:"decided_at"`
	ServedAt    any    `json:"served_at"`
	UntilAt     any    `json:"until_at"`
	// LastSeenAt is the suspect keys' latest request inside the prefix, null for evidence without it.
	LastSeenAt any `json:"last_seen_at"`
	ExpiredAt  any `json:"expired_at,omitempty"`
	// Never: listed, yet the never-list covers it now, so no fetch serves it.
	Never bool `json:"never,omitempty"`
}

type abuserFetch struct {
	Addr    string `json:"addr"`
	FirstAt any    `json:"first_at"`
	LastAt  any    `json:"last_at"`
	Fetches int64  `json:"fetches"`
	KeyID   string `json:"key_id"` // the latest fetch's key: its hash's first 8 hex characters
}

// abuserPass is the job's last pass: its start (null before the first), whether it read the whole window, its error.
type abuserPass struct {
	At       any    `json:"at"`
	Complete bool   `json:"complete"`
	Error    string `json:"error"`
}

type selfAddr struct {
	Addr    string `json:"addr"`
	Source  string `json:"source"`
	Host    string `json:"host"` // the tracked site's domain whose DNS gave Addr, "" for this host's own
	ASN     int64  `json:"asn"`
	Network string `json:"network"`
	Prefix  string `json:"prefix"`
	SeenAt  any    `json:"seen_at"`
}

// handleAbusers is GET /api/dash/abusers, read only and range-free: the list's live rows, its latest expired ones,
// who fetched it, the own addresses it never touches and the job's last pass. enabled says the list is kept at all (a key configured, or
// a simulated world); no_self says a fetch is served empty (no public own address known, or no never-list to ask).
func (s *Server) handleAbusers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var never *abuse.Never
	if s.AbuseNever != nil {
		n, err := s.AbuseNever(ctx)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		never = n
	}
	rows, err := s.DB.Abusers(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	fetches, err := s.DB.AbuserFetches(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	self, err := s.DB.SelfAddrs(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	var live, gone []store.Abuser
	for _, a := range rows {
		if a.Live() {
			live = append(live, a)
		} else {
			gone = append(gone, a)
		}
	}
	sort.SliceStable(live, func(i, j int) bool { return lessCIDR(live[i].Prefix, live[j].Prefix) })
	sort.SliceStable(gone, func(i, j int) bool {
		if !gone[i].ExpiredAt.Equal(gone[j].ExpiredAt) {
			return gone[i].ExpiredAt.After(gone[j].ExpiredAt)
		}
		return lessCIDR(gone[i].Prefix, gone[j].Prefix)
	})
	gone = gone[:min(len(gone), maxExpiredAbusers)]

	out := struct {
		Enabled bool          `json:"enabled"`
		Enforce bool          `json:"enforce"`
		NoSelf  bool          `json:"no_self"`
		Listed  []abuserRow   `json:"listed"`
		Expired []abuserRow   `json:"expired"`
		Fetches []abuserFetch `json:"fetches"`
		Self    []selfAddr    `json:"self"`
		Pass    *abuserPass   `json:"pass,omitempty"`
	}{Enabled: s.AbuseNever != nil, Enforce: s.AbusersEnforce, NoSelf: never == nil || never.NoSelf(), Listed: []abuserRow{},
		Expired: []abuserRow{}, Fetches: []abuserFetch{}, Self: []selfAddr{}}
	if s.AbusePass != nil {
		at, complete, msg := s.AbusePass()
		out.Pass = &abuserPass{At: iso(at), Complete: complete, Error: msg}
	}
	for _, a := range live {
		row := s.abuserRow(a)
		if p, err := netip.ParsePrefix(a.Prefix); never != nil && err == nil && never.Blocks(p) {
			row.Never = true
		}
		out.Listed = append(out.Listed, row)
	}
	for _, a := range gone {
		row := s.abuserRow(a)
		row.ExpiredAt = iso(a.ExpiredAt)
		out.Expired = append(out.Expired, row)
	}
	for _, f := range fetches {
		out.Fetches = append(out.Fetches, abuserFetch{Addr: f.Addr, FirstAt: iso(f.FirstAt), LastAt: iso(f.LastAt),
			Fetches: f.Fetches, KeyID: f.KeyID})
	}
	for _, a := range self {
		name, _ := s.networkName(a.ASN)
		out.Self = append(out.Self, selfAddr{Addr: a.Addr, Source: a.Source, Host: a.Host, ASN: a.ASN, Network: name,
			Prefix: a.Prefix, SeenAt: iso(a.SeenAt)})
	}
	apix.JSON(w, http.StatusOK, out)
}

// abuserRow is a as the dashboard shows it; its evidence unreadable shows as none.
func (s *Server) abuserRow(a store.Abuser) abuserRow {
	var ev abuse.Evidence
	_ = json.Unmarshal([]byte(a.Evidence), &ev)
	name, kind := s.networkName(a.ASN)
	probes := ev.Probes
	if probes == nil {
		probes = []string{}
	}
	sites := ev.Sites
	if sites == nil {
		sites = []string{}
	}
	var lastSeen any
	if ev.LastSeen > 0 {
		lastSeen = iso(time.UnixMilli(ev.LastSeen))
	}
	return abuserRow{Prefix: a.Prefix, ASN: a.ASN, Network: name, Kind: kind, Rule: a.Rule, Level: ev.Level,
		Requests: ev.Requests, Keys: ev.Keys, Children: ev.Children, Probes: probes, Share: ev.Share, Sites: sites,
		TooMany: ev.TooMany, NotFound: ev.NotFound, Wider: ev.Wider, WiderPrefix: ev.WiderPrefix, Strikes: a.Strikes,
		DecidedAt: iso(a.DecidedAt), ServedAt: iso(a.ServedAt), UntilAt: iso(a.UntilAt), LastSeenAt: lastSeen}
}

// lessCIDR orders prefixes IPv4 first, then by address and length; one that does not parse sorts last, by text.
func lessCIDR(a, b string) bool {
	pa, ea := netip.ParsePrefix(a)
	pb, eb := netip.ParsePrefix(b)
	switch {
	case ea != nil || eb != nil:
		if (ea == nil) != (eb == nil) {
			return ea == nil
		}
		return a < b
	case pa.Addr() != pb.Addr():
		return pa.Addr().Less(pb.Addr())
	}
	return pa.Bits() < pb.Bits()
}
