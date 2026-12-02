package store

import (
	"testing"
	"time"
)

func TestAbuserRows(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	at := time.UnixMilli(1_700_000_000_000)
	live := Abuser{Prefix: "198.51.100.7/32", ASN: 64500, Rule: "scraper", Evidence: `{"pages":9}`, Strikes: 1,
		DecidedAt: at}
	served := Abuser{Prefix: "2001:db8:1::/48", Rule: "prober", Evidence: "{}", Strikes: 2, DecidedAt: at,
		ServedAt: at.Add(time.Minute), UntilAt: at.Add(time.Hour)}
	old := Abuser{Prefix: "203.0.113.0/24", Rule: "scraper", Evidence: "{}", Strikes: 1, DecidedAt: at,
		ServedAt: at, UntilAt: at.Add(time.Hour), ExpiredAt: at.Add(time.Hour)}
	recent := Abuser{Prefix: "203.0.114.0/24", Rule: "scraper", Evidence: "{}", Strikes: 1, DecidedAt: at,
		ServedAt: at, UntilAt: at.Add(3 * time.Hour), ExpiredAt: at.Add(3 * time.Hour)}
	if err := st.WriteAbusers(ctx, []Abuser{live, served, old, recent}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := st.Abusers(ctx)
	if err != nil || len(got) != 4 {
		t.Fatalf("rows %+v %v", got, err)
	}
	// Ordered by prefix: 198.…, 2001:…, 203.0.113…, 203.0.114….
	a, b := got[0], got[1]
	if a.Prefix != live.Prefix || a.ASN != 64500 || a.Evidence != live.Evidence || !a.DecidedAt.Equal(at) ||
		!a.ServedAt.IsZero() || !a.UntilAt.IsZero() || !a.ExpiredAt.IsZero() || !a.Live() {
		t.Errorf("unserved row %+v", a)
	}
	if b.Prefix != served.Prefix || b.Strikes != 2 || !b.ServedAt.Equal(served.ServedAt) ||
		!b.UntilAt.Equal(served.UntilAt) || !b.ExpiredAt.IsZero() || !b.Live() {
		t.Errorf("served row %+v", b)
	}
	if got[2].Live() || !got[2].ExpiredAt.Equal(old.ExpiredAt) {
		t.Errorf("expired row %+v", got[2])
	}
	// LiveAbusers leaves the expired rows out and keeps prefix order.
	livers, err := st.LiveAbusers(ctx)
	if err != nil || len(livers) != 2 || livers[0].Prefix != live.Prefix || livers[1].Prefix != served.Prefix {
		t.Errorf("live rows %+v %v", livers, err)
	}

	// Upsert replaces the whole row, a set time back to NULL included; drop deletes.
	served.Strikes, served.ServedAt, served.UntilAt, served.Rule = 3, time.Time{}, time.Time{}, "scraper"
	if err := st.WriteAbusers(ctx, []Abuser{served}, []string{live.Prefix}); err != nil {
		t.Fatal(err)
	}
	got, err = st.Abusers(ctx)
	if err != nil || len(got) != 3 {
		t.Fatalf("after write %+v %v", got, err)
	}
	if b := got[0]; b.Prefix != served.Prefix || b.Strikes != 3 || b.Rule != "scraper" || !b.ServedAt.IsZero() ||
		!b.UntilAt.IsZero() {
		t.Errorf("replaced row %+v", b)
	}

	// Prune deletes only rows expired before before: not the live one, not the one expired since.
	n, err := st.PruneAbusers(ctx, at.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d %v", n, err)
	}
	got, err = st.Abusers(ctx)
	if err != nil || len(got) != 2 || got[0].Prefix != served.Prefix || got[1].Prefix != recent.Prefix {
		t.Errorf("after prune %+v %v", got, err)
	}
}

func TestAbuserFetch(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	at := time.UnixMilli(1_700_000_000_000)
	// 192.0.2.1 switches keys on its last fetch: the latest key wins.
	for i, f := range []struct{ addr, key string }{{"192.0.2.1", "0123abcd"}, {"192.0.2.1", "0123abcd"},
		{"192.0.2.2", "fedc9876"}, {"192.0.2.1", "4567ef01"}} {
		if err := st.NoteAbuserFetch(ctx, f.addr, f.key, at.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := st.AbuserFetches(ctx)
	if err != nil || len(fs) != 2 {
		t.Fatalf("fetches %+v %v", fs, err)
	}
	if f := fs[0]; f.Addr != "192.0.2.1" || f.Fetches != 3 || f.KeyID != "4567ef01" || !f.FirstAt.Equal(at) ||
		!f.LastAt.Equal(at.Add(3*time.Minute)) {
		t.Errorf("first fetcher %+v", f)
	}
	if f := fs[1]; f.Addr != "192.0.2.2" || f.Fetches != 1 || f.KeyID != "fedc9876" ||
		!f.FirstAt.Equal(at.Add(2*time.Minute)) || !f.LastAt.Equal(f.FirstAt) {
		t.Errorf("second fetcher %+v", f)
	}
}

func TestSelfAddrs(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	at := time.UnixMilli(1_700_000_000_000)
	if err := st.PutSelfAddrs(ctx, []SelfAddr{
		{Addr: "192.0.2.10", Source: "iface", SeenAt: at},
		{Addr: "2001:db8::10", Source: "dns", Host: "example.com", ASN: 64500, Prefix: "2001:db8::/32", SeenAt: at},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSelfAddrs(ctx, []SelfAddr{
		{Addr: "192.0.2.10", Source: "lookup", ASN: 64501, Prefix: "192.0.2.0/24", SeenAt: at.Add(time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.SelfAddrs(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("rows %+v %v", got, err)
	}
	if a := got[0]; a.Addr != "192.0.2.10" || a.Source != "lookup" || a.Host != "" || a.ASN != 64501 ||
		a.Prefix != "192.0.2.0/24" || !a.SeenAt.Equal(at.Add(time.Hour)) {
		t.Errorf("replaced row %+v", a)
	}
	if a := got[1]; a.Addr != "2001:db8::10" || a.Source != "dns" || a.Host != "example.com" || a.ASN != 64500 ||
		!a.SeenAt.Equal(at) {
		t.Errorf("kept row %+v", a)
	}

	// Pruned: the rows seen before the cut, not the one seen at it.
	if n, err := st.PruneSelfAddrs(ctx, at.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	got, err = st.SelfAddrs(ctx)
	if err != nil || len(got) != 1 || got[0].Addr != "192.0.2.10" {
		t.Errorf("after prune %+v %v", got, err)
	}
}
