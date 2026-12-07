package abuse

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/trakk/backend/internal/refdata"
	"github.com/trick77/trakk/backend/internal/store"
)

// fakeNet routes the lookup services' hosts to httptest servers and records the network each was dialled on.
type fakeNet struct {
	mu     sync.Mutex
	routes map[string]string // host → listener address
	dialed map[string]string // host → network
	v6Down bool
}

func (f *fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	f.mu.Lock()
	f.dialed[host] = network
	to, ok := f.routes[host]
	down := f.v6Down && network == "tcp6"
	f.mu.Unlock()
	if down {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
	}
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("no such host")}
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", to)
}

// serve starts a service at host answering body, or status when not 200.
func (f *fakeNet) serve(t *testing.T, host string, status int, body *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		b := *body
		f.mu.Unlock()
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, b)
	}))
	t.Cleanup(srv.Close)
	f.routes[host] = srv.Listener.Addr().String()
}

func (f *fakeNet) set(p *string, v string) {
	f.mu.Lock()
	*p = v
	f.mu.Unlock()
}

func newFakeNet(t *testing.T) (*fakeNet, *string) {
	f := &fakeNet{routes: map[string]string{}, dialed: map[string]string{}}
	v4 := "203.0.113.9\n"
	v6, garbage, fail := "2001:db8::9\n", "<html>nope</html>", "203.0.113.66"
	f.serve(t, "v4.test", 200, &v4)
	f.serve(t, "v6.test", 200, &v6)
	f.serve(t, "garbage.test", 200, &garbage)
	f.serve(t, "fail.test", 500, &fail)
	return f, &v4
}

// networks loads AS data holding the given AS → v4 prefix, named "Example <asn>".
func networks(t *testing.T, as map[int64][]string) *refdata.Networks {
	t.Helper()
	return refData(t, as).Networks()
}

// refData is reference data holding networks' AS table and no bot list.
func refData(t *testing.T, as map[int64][]string) *refdata.Data {
	t.Helper()
	dir := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for asn, ps := range as {
		body := fmt.Sprintf(`{"asn":%d,"metadata":{"handle":"EX","description":"Example %d","category":"isp"},
			"prefixes":{"ipv4":["%s"]}}`, asn, asn, strings.Join(ps, `","`))
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("as/%d/aggregated.json", asn), Mode: 0o644,
			Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "as-ip-blocks.tar.gz"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	d := refdata.New(refdata.Options{Dir: dir, Log: slog.New(slog.DiscardHandler)})
	d.LoadCached()
	if d.Networks() == nil {
		t.Fatal("AS data not loaded")
	}
	return d
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, v := range s {
		out[i] = netip.MustParseAddr(v)
	}
	return out
}

func byAddr(rows []store.SelfAddr) map[string]store.SelfAddr {
	m := map[string]store.SelfAddr{}
	for _, r := range rows {
		m[r.Addr] = r
	}
	return m
}

func TestSelf_Refresh(t *testing.T) {
	ctx := t.Context()
	st := openStore(t)
	f, v4 := newFakeNet(t)
	at := time.UnixMilli(1_700_000_000_000)
	for _, a := range []string{"192.0.2.77", "203.0.113.9", "10.1.1.1"} {
		if err := st.NoteAbuserFetch(ctx, a, "", at); err != nil {
			t.Fatal(err)
		}
	}
	nets := networks(t, map[int64][]string{64500: {"203.0.113.0/24", "198.51.100.0/24"}})
	var mu sync.Mutex
	dns := addrs("203.0.113.9", "2001:db8::53")
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		FQDN:   "example.com",
		Lookup: true,
		// The first of each family fails: a 500, then garbage.
		V4URLs: []string{"http://fail.test/", "http://v4.test/"},
		V6URLs: []string{"http://garbage.test/", "http://v6.test/"},
		Dial:   f.dial,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()
			if host != "example.com" {
				return nil, errors.New("unknown host")
			}
			return dns, nil
		},
		// Container interfaces: private, loopback, link-local, and one public.
		Interfaces: func() ([]netip.Addr, error) {
			return addrs("10.0.0.5", "127.0.0.1", "::1", "fe80::1", "198.51.100.4"), nil
		},
		Networks:  func() *refdata.Networks { mu.Lock(); defer mu.Unlock(); return nets },
		Log:       slog.New(slog.NewTextHandler(&buf, nil)),
		Now:       func() time.Time { return at.Add(time.Hour) },
		AllowDocs: true,
	})
	rows, err := s.Refresh(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	got := byAddr(rows)
	want := map[string]store.SelfAddr{
		"192.0.2.77":   {Source: "fetcher"},
		"198.51.100.4": {Source: "iface", ASN: 64500, Prefix: "198.51.100.0/24"},
		"2001:db8::53": {Source: "dns"},
		"2001:db8::9":  {Source: "lookup"},
		"203.0.113.9":  {Source: "lookup", ASN: 64500, Prefix: "203.0.113.0/24"},
	}
	if len(got) != len(want) {
		t.Fatalf("rows %+v", rows)
	}
	for a, w := range want {
		g, ok := got[a]
		if !ok || g.Source != w.Source || g.ASN != w.ASN || g.Prefix != w.Prefix {
			t.Errorf("%s = %+v, want %+v", a, g, w)
		}
	}
	if !got["192.0.2.77"].SeenAt.Equal(at) || !got["203.0.113.9"].SeenAt.Equal(at.Add(time.Hour)) {
		t.Errorf("seen %+v", rows)
	}
	if f.dialed["fail.test"] != "tcp4" || f.dialed["v4.test"] != "tcp4" || f.dialed["garbage.test"] != "tcp6" ||
		f.dialed["v6.test"] != "tcp6" {
		t.Errorf("dialled %v", f.dialed)
	}
	log := buf.String()
	if n := strings.Count(log, `msg="Own address" `); n != 5 {
		t.Errorf("%d first-run lines:\n%s", n, log)
	}
	for _, l := range []string{
		`level=INFO msg="Own address" addr=203.0.113.9 source=lookup asn=64500 prefix=203.0.113.0/24 network="Example 64500"`,
		`level=INFO msg="Own address" addr=192.0.2.77 source=fetcher asn=0 prefix="" network=""`,
	} {
		if !strings.Contains(log, l) {
			t.Errorf("missing %q in:\n%s", l, log)
		}
	}
	if strings.Contains(log, "WARN") || strings.Contains(log, "ERROR") {
		t.Errorf("a fallback warned:\n%s", log)
	}

	// Second run: a new v4 answer, v6 has no route, DNS has only the v6 record, the interface's network moved.
	buf.Reset()
	f.set(v4, "203.0.113.10\n")
	f.mu.Lock()
	f.v6Down = true
	f.mu.Unlock()
	moved := networks(t, map[int64][]string{64500: {"203.0.113.0/24"}, 64501: {"198.51.100.0/24"}})
	mu.Lock()
	dns, nets = addrs("2001:db8::53"), moved
	mu.Unlock()
	rows, err = s.Refresh(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	// Stored rows stay: 203.0.113.9 and 2001:db8::9 no longer detected, still there.
	if got := byAddr(rows); len(got) != 6 || got["203.0.113.9"].Source != "lookup" ||
		got["2001:db8::9"].Source != "lookup" || got["198.51.100.4"].ASN != 64501 {
		t.Errorf("after second run %+v", rows)
	}
	log = buf.String()
	for _, l := range []string{
		`level=INFO msg="Own address new" addr=203.0.113.10 source=lookup asn=64500`,
		`level=INFO msg="Own address no longer detected" addr=203.0.113.9 source=lookup`,
		`level=INFO msg="Own address no longer detected" addr=2001:db8::9 source=lookup`,
		`level=INFO msg="Own address moved network" addr=198.51.100.4 asn_was=64500 asn=64501`,
		`level=INFO msg="Own address lookup found no IPv6 route" family=v6`,
	} {
		if !strings.Contains(log, l) {
			t.Errorf("missing %q in:\n%s", l, log)
		}
	}
	if strings.Contains(log, `msg="Own address" `) || strings.Contains(log, "WARN") ||
		strings.Contains(log, "192.0.2.77") || strings.Contains(log, "2001:db8::53") {
		t.Errorf("unchanged addresses or a warning logged:\n%s", log)
	}
}

func TestSelf_WrongFamily(t *testing.T) {
	st := openStore(t)
	f, _ := newFakeNet(t)
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		Lookup: true,
		// The v6 service answers on the v4 side and the v4 one on the v6 side: neither counts.
		V4URLs:     []string{"http://v6.test/", "http://v4.test/"},
		V6URLs:     []string{"http://v4.test/"},
		Dial:       f.dial,
		Interfaces: func() ([]netip.Addr, error) { return nil, nil },
		Log:        slog.New(slog.NewTextHandler(&buf, nil)),
		AllowDocs:  true,
	})
	rows, err := s.Refresh(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Addr != "203.0.113.9" {
		t.Errorf("rows %+v", rows)
	}
	if !strings.Contains(buf.String(), `level=WARN msg="Own address lookup failed" family=v6`) {
		t.Errorf("no v6 warning:\n%s", buf.String())
	}
}

func TestSelf_LookupsFailKeepStored(t *testing.T) {
	ctx := t.Context()
	st := openStore(t)
	f, _ := newFakeNet(t)
	now := time.UnixMilli(1_700_000_000_000)
	seen := now.Add(-selfForget + time.Hour)
	if err := st.PutSelfAddrs(ctx, []store.SelfAddr{{Addr: "203.0.113.9", Source: "lookup", ASN: 64500,
		SeenAt: seen}}); err != nil {
		t.Fatal(err)
	}
	// A fetch from a stored own address keeps its source.
	if err := st.NoteAbuserFetch(ctx, "203.0.113.9", "", seen.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		FQDN:       "example.com",
		Lookup:     true,
		V4URLs:     []string{"http://fail.test/", "http://garbage.test/"},
		V6URLs:     []string{"http://nowhere.test/"},
		Dial:       f.dial,
		Resolve:    func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("SERVFAIL") },
		Interfaces: func() ([]netip.Addr, error) { return addrs("10.0.0.5", "fd00::5"), nil },
		Log:        slog.New(slog.NewTextHandler(&buf, nil)),
		Now:        func() time.Time { return now },
		AllowDocs:  true,
	})
	rows, err := s.Refresh(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Source != "lookup" || rows[0].ASN != 64500 || !rows[0].SeenAt.Equal(seen) {
		t.Errorf("rows %+v", rows)
	}
	log := buf.String()
	for _, l := range []string{
		`level=WARN msg="Own address lookup failed" family=v4`,
		`level=WARN msg="Own address lookup failed" family=v6`,
		`level=WARN msg="Own address DNS lookup failed" fqdn=example.com`,
		`level=INFO msg="Own address" addr=203.0.113.9 source=lookup asn=64500`,
	} {
		if !strings.Contains(log, l) {
			t.Errorf("missing %q in:\n%s", l, log)
		}
	}
	if NewNever(NeverOptions{Self: rows, AllowDocs: true}).NoSelf() {
		t.Error("NoSelf with a stored public address")
	}
}

// An own address or a fetcher not seen for selfForget is forgotten: a laptop's test fetch exempts its ISP a month,
// not for good.
func TestSelf_Forgets(t *testing.T) {
	ctx := t.Context()
	st := openStore(t)
	now := time.UnixMilli(1_700_000_000_000)
	if err := st.PutSelfAddrs(ctx, []store.SelfAddr{
		{Addr: "203.0.113.9", Source: "lookup", SeenAt: now.Add(-selfForget - time.Hour)},
		{Addr: "203.0.113.10", Source: "fetcher", SeenAt: now.Add(-selfForget - time.Hour)},
		{Addr: "203.0.113.11", Source: "lookup", SeenAt: now.Add(-selfForget + time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	for addr, at := range map[string]time.Time{
		"203.0.113.10": now.Add(-selfForget - time.Hour), // its last fetch too old: stays forgotten
		"203.0.113.12": now.Add(-day),
	} {
		if err := st.NoteAbuserFetch(ctx, addr, "", at); err != nil {
			t.Fatal(err)
		}
	}
	s := NewSelf(SelfOptions{
		Interfaces: func() ([]netip.Addr, error) { return addrs("198.51.100.4"), nil },
		Log:        slog.New(slog.DiscardHandler),
		Now:        func() time.Time { return now },
		AllowDocs:  true,
	})
	rows, err := s.Refresh(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	got := byAddr(rows)
	if len(got) != 3 || got["198.51.100.4"].Source != "iface" || got["203.0.113.11"].Source != "lookup" ||
		got["203.0.113.12"].Source != "fetcher" {
		t.Errorf("rows %+v", rows)
	}
}

func TestSelf_NoPublic(t *testing.T) {
	st := openStore(t)
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		Interfaces: func() ([]netip.Addr, error) { return addrs("10.0.0.5", "127.0.0.1", "fe80::1"), nil },
		Log:        slog.New(slog.NewTextHandler(&buf, nil)),
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("dialled with Lookup off")
			return nil, errors.New("off")
		},
		AllowDocs: true,
	})
	rows, err := s.Refresh(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Errorf("rows %+v", rows)
	}
	if !strings.Contains(buf.String(), `level=ERROR msg="No public address of this host known, abusers are served empty"`) {
		t.Errorf("no error line:\n%s", buf.String())
	}
	if !NewNever(NeverOptions{Self: rows, AllowDocs: true}).NoSelf() {
		t.Error("NoSelf false without rows")
	}
}

// A tracked site's A and AAAA records join as source dns with the domain as host; an address this host owns too keeps
// its own source and no host, a failing site keeps its stored rows, and every lookup has a deadline.
func TestSelf_Sites(t *testing.T) {
	ctx := t.Context()
	st := openStore(t)
	now := time.UnixMilli(1_700_000_000_000)
	if err := st.PutSelfAddrs(ctx, []store.SelfAddr{{Addr: "192.0.2.90", Source: "dns", Host: "example.net",
		SeenAt: now.Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []string
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		Sites:   []string{"example.com", "example.org", "example.net"},
		Timeout: time.Minute,
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			mu.Lock()
			asked = append(asked, host)
			mu.Unlock()
			if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > time.Minute {
				t.Errorf("%s: lookup without the timeout's deadline", host)
			}
			switch host {
			case "example.com":
				return addrs("192.0.2.80", "2001:db8::80"), nil
			case "example.org":
				return addrs("198.51.100.4"), nil
			}
			return nil, errors.New("SERVFAIL")
		},
		Interfaces: func() ([]netip.Addr, error) { return addrs("198.51.100.4"), nil },
		Log:        slog.New(slog.NewTextHandler(&buf, nil)),
		Now:        func() time.Time { return now },
		AllowDocs:  true,
	})
	rows, err := s.Refresh(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	got := byAddr(rows)
	want := map[string]store.SelfAddr{
		"192.0.2.80":   {Source: "dns", Host: "example.com"},
		"2001:db8::80": {Source: "dns", Host: "example.com"},
		"198.51.100.4": {Source: "iface"},
		"192.0.2.90":   {Source: "dns", Host: "example.net"},
	}
	if len(got) != len(want) {
		t.Fatalf("rows %+v", rows)
	}
	for a, w := range want {
		if g := got[a]; g.Source != w.Source || g.Host != w.Host {
			t.Errorf("%s = %+v, want %+v", a, g, w)
		}
	}
	if len(asked) != 3 {
		t.Errorf("asked %v", asked)
	}
	log := buf.String()
	for _, l := range []string{
		`level=WARN msg="Site address DNS lookup failed" domain=example.net`,
		`level=INFO msg="Site address" addr=192.0.2.80 source=dns asn=0 prefix="" network="" host=example.com`,
		`level=INFO msg="Own address" addr=198.51.100.4 source=iface`,
	} {
		if !strings.Contains(log, l) {
			t.Errorf("missing %q in:\n%s", l, log)
		}
	}
	if NewNever(NeverOptions{Self: rows, AllowDocs: true}).NoSelf() {
		t.Error("NoSelf with a public interface address")
	}
}

// Sites' addresses alone are no address of this host: the list stays empty and the error says so.
func TestSelf_SitesOnly(t *testing.T) {
	st := openStore(t)
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		Sites:      []string{"example.com"},
		Resolve:    func(context.Context, string) ([]netip.Addr, error) { return addrs("192.0.2.80"), nil },
		Interfaces: func() ([]netip.Addr, error) { return nil, nil },
		Log:        slog.New(slog.NewTextHandler(&buf, nil)),
		AllowDocs:  true,
	})
	rows, err := s.Refresh(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Host != "example.com" {
		t.Errorf("rows %+v", rows)
	}
	if !strings.Contains(buf.String(), `level=ERROR msg="No public address of this host known`) {
		t.Errorf("no error line:\n%s", buf.String())
	}
	if !NewNever(NeverOptions{Self: rows, AllowDocs: true}).NoSelf() {
		t.Error("a site's address ends NoSelf")
	}
}

// A stored own address stays own when one pass misses its source but a co-hosted site resolves to it: a site never
// demotes it, or the list is served empty.
func TestSelf_SiteKeepsOwn(t *testing.T) {
	ctx := t.Context()
	st := openStore(t)
	now := time.UnixMilli(1_700_000_000_000)
	seen := now.Add(-day)
	// 192.0.2.81's own row has lapsed: the site's answer makes it a site address.
	if err := st.PutSelfAddrs(ctx, []store.SelfAddr{
		{Addr: "192.0.2.80", Source: "dns", SeenAt: seen},
		{Addr: "192.0.2.81", Source: "dns", SeenAt: now.Add(-selfForget - time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	s := NewSelf(SelfOptions{
		FQDN:  "example.com",
		Sites: []string{"example.org"},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "example.org" {
				return addrs("192.0.2.80", "192.0.2.81"), nil
			}
			return nil, errors.New("SERVFAIL")
		},
		Interfaces: func() ([]netip.Addr, error) { return nil, nil },
		Log:        slog.New(slog.DiscardHandler),
		Now:        func() time.Time { return now },
		AllowDocs:  true,
	})
	rows, err := s.Refresh(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	got := byAddr(rows)
	if r := got["192.0.2.80"]; len(got) != 2 || r.Host != "" || r.Source != "dns" || !r.SeenAt.Equal(seen) {
		t.Errorf("rows %+v", rows)
	}
	if r := got["192.0.2.81"]; r.Host != "example.org" || !r.SeenAt.Equal(now) {
		t.Errorf("lapsed own row %+v, want a site address", r)
	}
	if NewNever(NeverOptions{Self: rows, AllowDocs: true}).NoSelf() {
		t.Error("NoSelf with a stored own address a site shares")
	}
}

// Site lookups run side by side: many sites behind a hung resolver cost a few timeouts, not one each.
func TestSelf_SitesConcurrent(t *testing.T) {
	st := openStore(t)
	sites := make([]string, 20)
	for i := range sites {
		sites[i] = fmt.Sprintf("s%d.example.com", i)
	}
	// Every lookup hangs until siteResolveLimit of them are in flight, which one after the other never are.
	var inFlight, unbounded atomic.Int64
	full := make(chan struct{})
	var once sync.Once
	s := NewSelf(SelfOptions{
		Sites:   sites,
		Timeout: 2 * waittest.HangGuard, // no lookup ends by itself within the guard
		Resolve: func(ctx context.Context, _ string) ([]netip.Addr, error) {
			if _, ok := ctx.Deadline(); !ok {
				unbounded.Add(1)
			}
			if inFlight.Add(1) == siteResolveLimit {
				once.Do(func() { close(full) })
			}
			defer inFlight.Add(-1)
			select {
			case <-full:
				return nil, errors.New("SERVFAIL")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		Interfaces: func() ([]netip.Addr, error) { return nil, nil },
		Log:        slog.New(slog.DiscardHandler),
		AllowDocs:  true,
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var err error
	go func() { defer close(done); _, err = s.Refresh(ctx, st) }()
	defer func() { cancel(); <-done }()
	waittest.Done(t, "site lookups side by side", full)
	waittest.Done(t, "refresh through", done)
	if err != nil {
		t.Fatal(err)
	}
	if n := unbounded.Load(); n > 0 {
		t.Errorf("%d lookups without a timeout", n)
	}
}

// Site rows log as such, and an address passing between this host and a site logs one line.
func TestSelf_SiteLogs(t *testing.T) {
	ctx := t.Context()
	st := openStore(t)
	now := time.UnixMilli(1_700_000_000_000)
	if err := st.NoteAbuserFetch(ctx, "192.0.2.83", "", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	iface, site := addrs("198.51.100.4"), addrs("192.0.2.80", "192.0.2.81")
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{
		Sites: []string{"example.org"},
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()
			return site, nil
		},
		Interfaces: func() ([]netip.Addr, error) { mu.Lock(); defer mu.Unlock(); return iface, nil },
		Log:        slog.New(slog.NewTextHandler(&buf, nil)),
		Now:        func() time.Time { return now },
		AllowDocs:  true,
	})
	if _, err := s.Refresh(ctx, st); err != nil {
		t.Fatal(err)
	}
	if l := `level=INFO msg="Site address" addr=192.0.2.81 source=dns asn=0 prefix="" network="" host=example.org`; !strings.Contains(buf.String(), l) {
		t.Errorf("missing %q in:\n%s", l, buf.String())
	}
	// Second run: the interface now holds a site's address, the site resolves to the fetcher's, adds one and drops
	// one.
	buf.Reset()
	mu.Lock()
	iface, site = addrs("192.0.2.80", "198.51.100.4"), addrs("192.0.2.80", "192.0.2.82", "192.0.2.83")
	mu.Unlock()
	if _, err := s.Refresh(ctx, st); err != nil {
		t.Fatal(err)
	}
	log := buf.String()
	for _, l := range []string{
		`level=INFO msg="Address now this host's" addr=192.0.2.80 host=example.org`,
		`level=INFO msg="Address now a site's" addr=192.0.2.83 host=example.org`,
		`level=INFO msg="Site address new" addr=192.0.2.82 source=dns asn=0 prefix="" network="" host=example.org`,
		`level=INFO msg="Site address gone" addr=192.0.2.81 source=dns asn=0 prefix="" network="" host=example.org`,
	} {
		if !strings.Contains(log, l) {
			t.Errorf("missing %q in:\n%s", l, log)
		}
	}
	if strings.Contains(log, "Own address") || strings.Count(log, "192.0.2.80") != 1 ||
		strings.Count(log, "192.0.2.83") != 1 {
		t.Errorf("a site's address logged as own, or a change twice:\n%s", log)
	}
}
