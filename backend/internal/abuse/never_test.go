package abuse

import (
	"net/netip"
	"testing"

	"github.com/trick77/trakk/backend/internal/refdata"
	"github.com/trick77/trakk/backend/internal/store"
)

func TestReserved(t *testing.T) {
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/32", "2001:2::/48", "2001:db8::/32",
		"2001:10::/28", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
		// Inside one, holding one, too short.
		"10.1.2.3/32", "172.31.255.0/24", "192.168.0.0/15", "240.0.0.0/4", "fd12:3456::/32", "ff02::1/128",
		"::ffff:10.0.0.1/128",
	} {
		if !Reserved(netip.MustParsePrefix(s)) {
			t.Errorf("Reserved(%s) = false", s)
		}
	}
	// With AllowDocs 198.0.0.0/7 overlaps nothing reserved: its length alone reserves it.
	if !reserved(netip.MustParsePrefix("198.0.0.0/7"), true) {
		t.Error("a /7 is not reserved")
	}
	if reserved(netip.MustParsePrefix("203.0.113.0/24"), true) || reserved(netip.MustParsePrefix("2001:db8::/32"), true) {
		t.Error("a documentation prefix counts as reserved under AllowDocs")
	}
	if !Reserved(netip.Prefix{}) {
		t.Error("an invalid prefix is not reserved")
	}
}

func TestNever_AllowDocs(t *testing.T) {
	docs := []string{"192.0.2.0/24", "198.51.100.7/32", "203.0.113.0/24", "198.18.0.0/15", "2001:db8:1::/48"}
	strict, sim := NewNever(NeverOptions{}), NewNever(NeverOptions{AllowDocs: true})
	for _, s := range docs {
		p := netip.MustParsePrefix(s)
		if !strict.Blocks(p) {
			t.Errorf("without AllowDocs %s not blocked", s)
		}
		if sim.Blocks(p) {
			t.Errorf("with AllowDocs %s blocked", s)
		}
	}
	for _, s := range []string{"10.0.0.0/8", "10.9.9.9/32", "fc00::/7", "fd00::1/128", "127.0.0.1/32", "::1/128",
		"224.0.0.1/32", "ff02::1/128", "192.0.0.0/22"} {
		if !sim.Blocks(netip.MustParsePrefix(s)) {
			t.Errorf("with AllowDocs %s not blocked", s)
		}
	}
}

func TestNever_Blocks(t *testing.T) {
	bots := &refdata.Bots{Providers: []*refdata.Provider{
		{Name: "Pinger", Class: "monitor", Ranges: []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")}},
		{Name: "Crawler", Class: "bot", Ranges: []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::/48")}},
	}}
	n := NewNever(NeverOptions{
		Manual: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")},
		Self: []store.SelfAddr{
			{Addr: "203.0.113.9", Source: "lookup", ASN: 64500, Prefix: "203.0.113.0/25"},
			{Addr: "2001:db8:1:2::9", Source: "iface"},
			{Addr: "not an address", Source: "dns", ASN: 64999},
		},
		Bots:      bots,
		AllowDocs: true,
	})
	for _, c := range []struct {
		p     string
		asn   int64
		block bool
	}{
		{"203.0.113.9/32", 0, true},         // own address
		{"203.0.113.0/24", 0, true},         // holds it
		{"203.0.113.10/32", 64500, false},   // a neighbour in its announced prefix and AS
		{"203.0.113.64/26", 0, false},       // its announced prefix, without the address
		{"203.0.113.128/25", 0, false},      // beside it
		{"198.51.100.0/26", 64500, false},   // another prefix of the own AS
		{"198.51.100.200/32", 0, true},      // monitor range
		{"2001:db8:ff:1::/64", 0, true},     // crawler range
		{"2001:db8:1:2:ffff::/80", 0, true}, // own /64
		{"2001:db8:1:3::/64", 0, false},     // the next /64
		{"192.0.2.8/30", 0, true},           // manual
		{"192.0.2.128/25", 0, false},        // unrelated
		{"::ffff:203.0.113.9/128", 0, true}, // own address, mapped
		{"198.51.100.0/26", 64999, false},   // an unreadable row adds nothing
	} {
		p := netip.MustParsePrefix(c.p)
		if got := n.Blocks(p); got != c.block {
			t.Errorf("Blocks(%s) = %v", c.p, got)
		}
		if got := n.Skip(p, c.asn); got != c.block {
			t.Errorf("Skip(%s, %d) = %v", c.p, c.asn, got)
		}
	}
	if n.NoSelf() {
		t.Error("NoSelf with public own addresses")
	}
}

func TestNever_NoSelf(t *testing.T) {
	if !NewNever(NeverOptions{AllowDocs: true}).NoSelf() {
		t.Error("no rows: NoSelf false")
	}
	reservedOnly := []store.SelfAddr{{Addr: "10.0.0.1", Source: "iface"}, {Addr: "fe80::1", Source: "iface"}}
	if !NewNever(NeverOptions{Self: reservedOnly, AllowDocs: true}).NoSelf() {
		t.Error("reserved rows only: NoSelf false")
	}
	docOnly := []store.SelfAddr{{Addr: "203.0.113.9", Source: "lookup"}}
	if !NewNever(NeverOptions{Self: docOnly}).NoSelf() {
		t.Error("a documentation address is public without AllowDocs")
	}
	fetcher := []store.SelfAddr{{Addr: "198.51.100.4", Source: "fetcher"}}
	fn := NewNever(NeverOptions{Self: fetcher, AllowDocs: true})
	if !fn.NoSelf() {
		t.Error("a fetcher row alone ends NoSelf")
	}
	if !fn.Blocks(netip.MustParsePrefix("198.51.100.4/32")) {
		t.Error("a fetcher row is not on the never-list")
	}
	site := []store.SelfAddr{{Addr: "192.0.2.80", Source: "dns", Host: "example.com"}}
	sn := NewNever(NeverOptions{Self: site, AllowDocs: true})
	if !sn.NoSelf() {
		t.Error("a site's address alone ends NoSelf")
	}
	if !sn.Blocks(netip.MustParsePrefix("192.0.2.80/32")) {
		t.Error("a site's address is not on the never-list")
	}
	withIface := []store.SelfAddr{fetcher[0], {Addr: "203.0.113.9", Source: "iface"}}
	if NewNever(NeverOptions{Self: withIface, AllowDocs: true}).NoSelf() {
		t.Error("a public interface address beside a fetcher: NoSelf true")
	}
	if NewNever(NeverOptions{AllowDocs: true}).Blocks(netip.MustParsePrefix("203.0.113.0/24")) {
		t.Error("an empty never set blocks a public prefix")
	}
}
