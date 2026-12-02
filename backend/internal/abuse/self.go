package abuse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/trakk/backend/internal/refdata"
	"github.com/trick77/trakk/backend/internal/store"
)

// SelfOptions configures NewSelf.
type SelfOptions struct {
	FQDN       string                                                            // PUBLIC_FQDN; its A/AAAA records are own addresses
	Sites      []string                                                          // tracked sites' domains: A/AAAA are site addresses
	Lookup     bool                                                              // ask the public-address services; off: interfaces, DNS and fetchers only
	V4URLs     []string                                                          // first answer wins
	V6URLs     []string                                                          // first answer wins
	Timeout    time.Duration                                                     // per request, default 5s
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error) // test hook; default net.Dialer
	Resolve    func(ctx context.Context, host string) ([]netip.Addr, error)      // default net.DefaultResolver
	Interfaces func() ([]netip.Addr, error)                                      // default net.InterfaceAddrs
	Networks   func() *refdata.Networks                                          // for asn and announced prefix; may return nil
	Log        *slog.Logger
	Now        func() time.Time
	AllowDocs  bool // as NeverOptions.AllowDocs
}

// selfForget is how long an own address or a fetcher stays exempt once last seen: a laptop's test fetch must not
// exempt its ISP forever.
const selfForget = 30 * 24 * time.Hour

// Default public-address services, tried in order.
var (
	defaultV4URLs = []string{"https://ipv4.o11.net", "https://ipv4.icanhazip.com"}
	defaultV6URLs = []string{"https://ipv6.o11.net", "https://ipv6.icanhazip.com"}
)

// Self learns this host's public addresses.
type Self struct {
	o      SelfOptions
	last   map[string]store.SelfAddr
	logged bool
}

// NewSelf returns a Self for o, defaults filled.
func NewSelf(o SelfOptions) *Self {
	if len(o.V4URLs) == 0 {
		o.V4URLs = defaultV4URLs
	}
	if len(o.V6URLs) == 0 {
		o.V6URLs = defaultV6URLs
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	if o.Resolve == nil {
		o.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if o.Interfaces == nil {
		o.Interfaces = interfaceAddrs
	}
	if o.Networks == nil {
		o.Networks = func() *refdata.Networks { return nil }
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Self{o: o}
}

func interfaceAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if na, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, na.Unmap())
		}
	}
	return out, nil
}

// Refresh detects the public addresses, adds the fetchers as source 'fetcher', stores them, forgets the rows not seen
// for selfForget and returns every stored row.
func (s *Self) Refresh(ctx context.Context, st *store.Store) ([]store.SelfAddr, error) {
	now := s.o.Now()
	found := map[string]store.SelfAddr{}
	add := func(a netip.Addr, source, host string, seen time.Time) {
		a = a.Unmap()
		if !a.IsValid() || reserved(hostPrefix(a), s.o.AllowDocs) {
			return
		}
		if _, ok := found[a.String()]; ok {
			return
		}
		found[a.String()] = store.SelfAddr{Addr: a.String(), Source: source, Host: host, SeenAt: seen}
	}

	if s.o.Lookup {
		if a, ok := s.lookup(ctx, "v4"); ok {
			add(a, "lookup", "", now)
		}
		if a, ok := s.lookup(ctx, "v6"); ok {
			add(a, "lookup", "", now)
		}
	}
	if s.o.FQDN != "" {
		as, err := s.resolve(ctx, s.o.FQDN)
		if err != nil {
			s.o.Log.Warn("Own address DNS lookup failed", "fqdn", s.o.FQDN, logging.Err(err))
		}
		for _, a := range as {
			add(a, "dns", "", now)
		}
	}
	if as, err := s.o.Interfaces(); err != nil {
		s.o.Log.Warn("Own interface addresses unreadable", logging.Err(err))
	} else {
		for _, a := range as {
			add(a, "iface", "", now)
		}
	}
	stored, err := st.SelfAddrs(ctx)
	if err != nil {
		return nil, err
	}
	other := map[string]bool{}
	own := map[string]store.SelfAddr{}
	for _, r := range stored {
		if r.Source != "fetcher" {
			other[r.Addr] = true
			if r.Host == "" && !r.SeenAt.Before(now.Add(-selfForget)) {
				own[r.Addr] = r
			}
		}
	}
	// A site's address after this host's own: an address both share keeps its own source and no host. A stored own
	// address stays own when this pass missed it, a co-hosted site never demotes it. It keeps its stored seen time, so
	// it still lapses under selfForget; once lapsed, a site's answer makes it a site address.
	for _, sa := range s.resolveSites(ctx) {
		if sa.err != nil {
			s.o.Log.Warn("Site address DNS lookup failed", "domain", sa.domain, logging.Err(sa.err))
		}
		for _, a := range sa.addrs {
			if r, ok := own[a.Unmap().String()]; ok {
				add(a, r.Source, "", r.SeenAt)
				continue
			}
			add(a, "dns", sa.domain, now)
		}
	}
	fetches, err := st.AbuserFetches(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range fetches {
		a, err := netip.ParseAddr(f.Addr)
		if err != nil || other[a.Unmap().String()] || f.LastAt.Before(now.Add(-selfForget)) {
			continue
		}
		add(a, "fetcher", "", f.LastAt)
	}

	nets := s.o.Networks()
	rows := make([]store.SelfAddr, 0, len(found))
	for _, r := range found {
		if as, p, ok := nets.LookupPrefix(netip.MustParseAddr(r.Addr)); ok {
			r.ASN, r.Prefix = as.ASN, p.String()
			found[r.Addr] = r
		}
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b store.SelfAddr) int { return strings.Compare(a.Addr, b.Addr) })
	if err := st.PutSelfAddrs(ctx, rows); err != nil {
		return nil, err
	}
	if _, err := st.PruneSelfAddrs(ctx, now.Add(-selfForget)); err != nil {
		return nil, err
	}
	all, err := st.SelfAddrs(ctx)
	if err != nil {
		return nil, err
	}
	s.logChanges(nets, found, all)
	return all, nil
}

// resolve is one DNS lookup under the request timeout: a hung resolver must not stall the pass.
func (s *Self) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	return s.o.Resolve(ctx, host)
}

// siteResolveLimit bounds the site lookups in flight.
const siteResolveLimit = 8

type siteAddrs struct {
	domain string
	addrs  []netip.Addr
	err    error
}

// resolveSites looks up every site, siteResolveLimit at a time, each under the request timeout: many sites behind a
// hung resolver must not stall the pass. The answers come in the order of o.Sites.
func (s *Self) resolveSites(ctx context.Context) []siteAddrs {
	out := make([]siteAddrs, len(s.o.Sites))
	sem := make(chan struct{}, siteResolveLimit)
	var wg sync.WaitGroup
	for i, d := range s.o.Sites {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			as, err := s.resolve(ctx, d)
			out[i] = siteAddrs{domain: d, addrs: as, err: err}
		}()
	}
	wg.Wait()
	return out
}

// logChanges logs every public address on the first refresh, the changes since the previous one later.
func (s *Self) logChanges(nets *refdata.Networks, found map[string]store.SelfAddr, all []store.SelfAddr) {
	name := func(asn int64) string {
		as, _ := nets.ByASN(asn)
		return as.Name
	}
	// line logs an own row under own's message, a site's row under site's.
	line := func(own, site string, r store.SelfAddr) {
		msg := own
		args := []any{"addr", r.Addr, "source", r.Source, "asn", r.ASN, "prefix", r.Prefix, "network", name(r.ASN)}
		if r.Host != "" {
			msg = site
			args = append(args, "host", r.Host)
		}
		s.o.Log.Info(msg, args...)
	}
	public := false
	for _, r := range all {
		a, err := netip.ParseAddr(r.Addr)
		if err != nil || reserved(hostPrefix(a), s.o.AllowDocs) {
			continue
		}
		// A site's address proves nothing about this host: the site may run on another server.
		public = public || r.Host == ""
		if !s.logged {
			line("Own address", "Site address", r)
		}
	}
	if s.logged {
		for _, r := range sortedRows(found) {
			was, ok := s.last[r.Addr]
			switch {
			case !ok:
				line("Own address new", "Site address new", r)
			case was.Host != r.Host && r.Host != "":
				s.o.Log.Info("Address now a site's", "addr", r.Addr, "host", r.Host)
			case was.Host != r.Host:
				s.o.Log.Info("Address now this host's", "addr", r.Addr, "host", was.Host)
			case was.ASN != r.ASN && r.Host != "":
				s.o.Log.Info("Site address moved network", "addr", r.Addr, "asn_was", was.ASN, "asn", r.ASN,
					"host", r.Host)
			case was.ASN != r.ASN:
				s.o.Log.Info("Own address moved network", "addr", r.Addr, "asn_was", was.ASN, "asn", r.ASN)
			}
		}
		for _, r := range sortedRows(s.last) {
			if _, ok := found[r.Addr]; !ok {
				line("Own address no longer detected", "Site address gone", r)
			}
		}
	}
	if !public {
		s.o.Log.Error("No public address of this host known, abusers are served empty")
	}
	s.logged, s.last = true, found
}

func sortedRows(m map[string]store.SelfAddr) []store.SelfAddr {
	out := make([]store.SelfAddr, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b store.SelfAddr) int { return strings.Compare(a.Addr, b.Addr) })
	return out
}

// lookup asks the family's services for this host's public address; the first good answer wins.
func (s *Self) lookup(ctx context.Context, family string) (netip.Addr, bool) {
	urls, network := s.o.V4URLs, "tcp4"
	if family == "v6" {
		urls, network = s.o.V6URLs, "tcp6"
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return s.o.Dial(ctx, network, addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: s.o.Timeout}
	var lastErr error
	for _, u := range urls {
		a, err := s.ask(ctx, client, u, family)
		if err == nil {
			return a, true
		}
		lastErr = err
	}
	if family == "v6" && noRoute(lastErr) {
		s.o.Log.Info("Own address lookup found no IPv6 route", "family", family, logging.Err(lastErr))
	} else {
		s.o.Log.Warn("Own address lookup failed", "family", family, logging.Err(lastErr))
	}
	return netip.Addr{}, false
}

// ask is one service's answer, checked for family and publicness.
func (s *Self) ask(ctx context.Context, client *http.Client, u, family string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return netip.Addr{}, err
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s: %w", u, err)
	}
	if v4 := a.Is4() || a.Is4In6(); v4 != (family == "v4") {
		return netip.Addr{}, fmt.Errorf("%s: %s is not %s", u, a, family)
	}
	a = a.Unmap()
	if reserved(hostPrefix(a), s.o.AllowDocs) {
		return netip.Addr{}, fmt.Errorf("%s: %s is not public", u, a)
	}
	return a, nil
}

// noRoute is true when err is a dial that found no route or was refused: a host without IPv6.
func noRoute(err error) bool {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "dial" {
		return false
	}
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EADDRNOTAVAIL)
}
