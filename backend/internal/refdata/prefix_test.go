package refdata

import (
	"net/netip"
	"testing"
)

func TestPrefixTable_LookupBits(t *testing.T) {
	var tab PrefixTable
	tab.Insert(netip.MustParsePrefix("10.0.0.0/8"), 1)
	tab.Insert(netip.MustParsePrefix("10.1.0.0/16"), 2)
	tab.Insert(netip.MustParsePrefix("10.1.2.0/24"), 3)
	tab.Insert(netip.MustParsePrefix("2001:db8::/29"), 4)
	tab.Insert(netip.MustParsePrefix("2001:db8:1::/48"), 5)
	tab.Build()

	for _, c := range []struct {
		addr string
		v    int32
		bits int
		ok   bool
	}{
		{"10.1.2.3", 3, 24, true},
		{"10.1.3.3", 2, 16, true},
		{"10.2.0.1", 1, 8, true},
		{"::ffff:10.1.2.3", 3, 24, true},
		{"::ffff:10.2.0.1", 1, 8, true},
		{"11.0.0.1", 0, 0, false},
		{"2001:db8:1::1", 5, 48, true},
		{"2001:db8:2::1", 4, 29, true},
		{"2001:dc0::1", 0, 0, false},
	} {
		v, bits, ok := tab.LookupBits(netip.MustParseAddr(c.addr))
		if v != c.v || bits != c.bits || ok != c.ok {
			t.Errorf("LookupBits(%s) = %d, %d, %v; want %d, %d, %v", c.addr, v, bits, ok, c.v, c.bits, c.ok)
		}
		if lv, lok := tab.Lookup(netip.MustParseAddr(c.addr)); lv != c.v || lok != c.ok {
			t.Errorf("Lookup(%s) = %d, %v; want %d, %v", c.addr, lv, lok, c.v, c.ok)
		}
	}
	if v, bits, ok := tab.LookupBits(netip.Addr{}); v != 0 || bits != 0 || ok {
		t.Errorf("LookupBits(invalid) = %d, %d, %v", v, bits, ok)
	}
}
